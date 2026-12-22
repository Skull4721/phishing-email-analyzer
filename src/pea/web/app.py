"""FastAPI + Jinja web interface.

Hostile-input rules:
- Request bodies are capped by a raw ASGI middleware *before* parsing.
- Jinja autoescaping is on for every template; nothing from the email is marked safe.
- The email's HTML is never rendered; only extracted, de-fanged text is shown.
- A strict Content-Security-Policy blocks scripts, frames and remote content.
- No outbound lookups. Multipart uploads can spool to temporary storage.
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from pea import __version__
from pea.analyzer import analyze_bytes
from pea.config import Config
from pea.evaluate import load_manifest, read_sample
from pea.parser import MAX_MESSAGE_BYTES

HERE = Path(__file__).resolve().parent
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_SAMPLES = HERE.parents[2] / "samples"

SECURITY_HEADERS = {
    "content-security-policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
    "cache-control": "no-store",
}


class HardeningMiddleware:
    """Outermost ASGI layer: body size cap plus security headers on every response.

    The cap is enforced on the declared Content-Length *and* on the bytes actually
    received (chunked uploads), without buffering. Once the cap is hit, anything
    the inner app tries to send is dropped and a 413 is sent instead.
    """

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                raw = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.decode("latin-1").lower() not in SECURITY_HEADERS
                ]
                raw += [(k.encode(), v.encode()) for k, v in SECURITY_HEADERS.items()]
                message = {**message, "headers": raw}
            await send(message)

        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None:
            try:
                too_big = not declared.isdigit() or int(declared) > self.max_bytes
            except ValueError:
                too_big = True
            if too_big:
                await self._reject(scope, receive, send_with_headers)
                return

        received = 0
        exceeded = False

        async def limited_receive() -> Message:
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    exceeded = True
                    raise _TooLarge
            return message

        async def guarded_send(message: Message) -> None:
            if not exceeded:
                await send_with_headers(message)

        with contextlib.suppress(_TooLarge):
            await self.app(scope, limited_receive, guarded_send)
        if exceeded:
            await self._reject(scope, receive, send_with_headers)

    async def _reject(self, scope: Scope, receive: Receive, send: Send) -> None:
        response = PlainTextResponse(
            f"Request too large. The limit is {self.max_bytes // 1024} KiB.", status_code=413
        )
        await response(scope, receive, send)


class _TooLarge(Exception):
    pass


def _load_samples(folder: Path) -> list[dict]:
    manifest = folder / "manifest.json"
    if not manifest.is_file():
        return []
    try:
        return load_manifest(folder)
    except (OSError, ValueError, RecursionError):
        return []


def create_app(
    cfg: Config | None = None,
    max_bytes: int | None = None,
    samples_dir: Path | None = None,
) -> ASGIApp:
    cfg = cfg or Config.load()
    if max_bytes is None:
        max_bytes = int(os.environ.get("PEA_MAX_UPLOAD_BYTES", DEFAULT_MAX_BYTES))
    if not 1 <= max_bytes <= MAX_MESSAGE_BYTES:
        raise ValueError("Invalid upload limit")
    if (
        samples_dir is None
        and not os.environ.get("PEA_SAMPLES_DIR")
        and not (HERE.parents[2] / "pyproject.toml").is_file()
    ):
        samples_dir = HERE / "samples"
    samples_dir = samples_dir or Path(os.environ.get("PEA_SAMPLES_DIR", DEFAULT_SAMPLES))
    samples = _load_samples(samples_dir)
    sample_files = {s["file"] for s in samples}

    app = FastAPI(
        title="Phishing Email Analyzer",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])

    @app.exception_handler(ValueError)
    async def invalid_message(request: Request, exc: ValueError):
        if request.url.path == "/api/analyze":
            return JSONResponse({"error": "Unreadable message"}, 400)
        return page(request, "index.html", 400, error="Unreadable message")

    templates = Jinja2Templates(directory=HERE / "templates")
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    def page(request: Request, name: str, status: int = 200, **ctx) -> HTMLResponse:
        ctx.setdefault("samples", samples)
        ctx.setdefault("max_kib", max_bytes // 1024)
        return templates.TemplateResponse(request, name, ctx, status_code=status)

    def report_page(request: Request, data: bytes, source: str) -> HTMLResponse:
        report = analyze_bytes(data, cfg)
        return page(request, "report.html", report=report, r=report.to_dict(), source=source)

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> HTMLResponse:
        return page(request, "index.html")

    @app.post("/analyze", response_class=HTMLResponse)
    async def analyze(request: Request) -> HTMLResponse:
        async with request.form(max_files=1, max_fields=4, max_part_size=max_bytes) as form:
            upload = form.get("file")
            raw = form.get("raw")
            data = b""
            source = ""
            if isinstance(upload, UploadFile) and upload.filename:
                data = await upload.read(max_bytes + 1)
                source = f"uploaded file {upload.filename}"
            elif isinstance(raw, str) and raw.strip():
                data = raw.encode("utf-8", "replace")
                source = "pasted message source"
        if not data:
            return page(
                request,
                "index.html",
                400,
                error="Choose an .eml file or paste the raw message source.",
            )
        if len(data) > max_bytes:
            return page(
                request,
                "index.html",
                413,
                error=f"That message is over the {max_bytes // 1024} KiB limit.",
            )
        return await run_in_threadpool(report_page, request, data, source)

    @app.get("/samples/{name}", response_class=HTMLResponse)
    def sample(request: Request, name: str) -> HTMLResponse:
        if name not in sample_files:  # allow-list: no path traversal possible
            return page(request, "index.html", 404, error="Unknown sample.")
        try:
            data = read_sample(samples_dir, name)
        except (OSError, ValueError):
            return page(request, "index.html", 404, error="Unavailable sample.")
        return report_page(request, data, f"sample {name}")

    @app.post("/api/analyze")
    async def api_analyze(request: Request) -> Response:
        data = await request.body()
        if not data.strip():
            return JSONResponse({"error": "Send the raw .eml bytes as the request body."}, 400)
        report = await run_in_threadpool(analyze_bytes, data, cfg)
        return JSONResponse(report.to_dict())

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"status": "ok", "version": __version__}

    # Wrap outside FastAPI so the cap also applies before its error middleware.
    return HardeningMiddleware(app, max_bytes)


def run() -> None:  # pragma: no cover - thin wrapper used by `python -m pea.web`
    import uvicorn

    uvicorn.run(
        create_app(),
        host="127.0.0.1",
        access_log=False,
        proxy_headers=False,
        port=int(os.environ.get("PEA_PORT", "8000")),
    )
