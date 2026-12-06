"""Generate the synthetic sample dataset in ``samples/``.

All companies, people and domains are fictional (.test / .example). Attachment
"programs" are harmless placeholder bytes that only *start* with a file
signature (for example "MZ"); none of them can run.

Run:  python scripts/make_samples.py
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
MX = "mx.bluepeakfreight.test"
SAMPLES: list[dict] = []


def received(from_host: str, ip: str, by: str, when: str) -> str:
    return f"from {from_host} ({from_host} [{ip}]) by {by} with ESMTPS; {when}"


def auth(spf: str | None, dkim: str | None, dmarc: str | None, domain: str) -> str:
    parts = [MX]
    if spf:
        parts.append(f"spf={spf} smtp.mailfrom={domain}")
    if dkim:
        parts.append(f"dkim={dkim} header.d={domain}")
    if dmarc:
        parts.append(f"dmarc={dmarc} header.from={domain}")
    return "; ".join(parts) if len(parts) > 1 else f"{MX}; none"


def base(
    *,
    subject: str,
    from_: str,
    to: str = "Sam Lee <sam.lee@bluepeakfreight.test>",
    date: str | None = None,
    return_path: str,
    hops: list[str],
    auth_results: str | None,
    reply_to: str | None = None,
    message_id: str | None = "auto",
) -> EmailMessage:
    msg = EmailMessage()
    msg["Return-Path"] = f"<{return_path}>"
    for hop in hops:  # newest first, as on the wire
        msg["Received"] = hop
    if auth_results:
        msg["Authentication-Results"] = auth_results
    msg["From"] = from_
    msg["To"] = to
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Subject"] = subject
    # Default: the sender's clock matches the first (oldest) hop.
    msg["Date"] = date or hops[-1].rsplit(";", 1)[1].strip()
    if message_id == "auto":
        digest = hashlib.sha256(subject.encode()).hexdigest()[:12]
        msg["Message-ID"] = f"<{digest}.{len(SAMPLES)}@{return_path.split('@')[-1]}>"
    elif message_id:
        msg["Message-ID"] = message_id
    return msg


def fix_boundaries(msg: EmailMessage, prefix: str) -> None:
    for i, part in enumerate(msg.walk()):
        if part.is_multipart():
            part.set_boundary(f"=_{prefix}_{i}")


def save(name: str, msg: EmailMessage | bytes, label: str, description: str) -> None:
    if isinstance(msg, EmailMessage):
        fix_boundaries(msg, name.split("-")[0])
        data = msg.as_bytes(policy=SMTP)
    else:
        data = msg
    (OUT / name).write_bytes(data)
    SAMPLES.append({"file": name, "label": label, "description": description})


def zip_bytes(members: dict[str, bytes], encrypted: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(zipfile.ZipInfo(name, date_time=(2026, 11, 1, 8, 0, 0)), data)
    # Only the "encrypted" flag is set; the placeholder data stays readable.
    return set_zip_encrypted_flag(buf.getvalue()) if encrypted else buf.getvalue()


def set_zip_encrypted_flag(data: bytes) -> bytes:
    """Set the "encrypted" bit in every local and central header of a ZIP.

    Python's zipfile cannot write encrypted archives; for synthetic test data we
    only need the flag that real encrypted archives carry.
    """
    out = bytearray(data)
    for sig, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        start = 0
        while (idx := out.find(sig, start)) != -1:
            out[idx + offset] |= 0x01
            start = idx + 4
    return bytes(out)


PDF = b"%PDF-1.4\n% Synthetic sample document for phishing-email-analyzer\n%%EOF\n"
PLACEHOLDER = b"Harmless synthetic placeholder bytes. This is not a program."


def internal_hops(sender_host: str, when: str) -> list[str]:
    return [
        received("mail01.bluepeakfreight.test", "10.20.1.15", MX, when),
        received(sender_host, "10.20.4.33", "mail01.bluepeakfreight.test", when),
    ]


def external_hops(sender_host: str, ip: str, when1: str, when2: str) -> list[str]:
    return [
        received("edge.bluepeakfreight.test", "10.20.0.5", MX, when2),
        received(sender_host, ip, "edge.bluepeakfreight.test", when1),
    ]


def build() -> None:
    OUT.mkdir(exist_ok=True)
    for old in OUT.glob("*.eml"):
        old.unlink()

    # ------------------------------------------------------------ benign
    m = base(
        subject="Freight Weekly: diesel prices, port congestion and new HOS guidance",
        from_="Freight Weekly <news@freightweekly.example>",
        return_path="bounce-7731@esp-mailer.example",
        hops=external_hops(
            "out12.esp-mailer.example",
            "198.51.100.20",
            "Tue, 03 Nov 2026 15:13:40 +0000",
            "Tue, 03 Nov 2026 15:13:42 +0000",
        ),
        auth_results=auth("pass", "pass", "pass", "freightweekly.example"),
    )
    m.set_content(
        "Freight Weekly - issue 212\n\nDiesel averaged slightly lower this week. Read more:\n"
        "https://freightweekly.example/issues/212\n\nUnsubscribe: "
        "https://freightweekly.example/unsubscribe?u=abc123\n"
    )
    m.add_alternative(
        "<html><body><h1>Freight Weekly #212</h1><p>Diesel averaged slightly lower.</p>"
        '<p><a href="https://freightweekly.example/issues/212">Read the full issue</a></p>'
        '<p><a href="https://freightweekly.example/unsubscribe?u=abc123">Unsubscribe</a></p>'
        "</body></html>",
        subtype="html",
    )
    save(
        "01-newsletter.eml",
        m,
        "Likely safe",
        "Industry newsletter sent through a mailing service (Return-Path differs, DMARC passes)",
    )

    m = base(
        subject="Planned maintenance: VPN unavailable Saturday 22:00-23:00",
        from_="IT Support <it-support@bluepeakfreight.test>",
        to="All Staff <all-staff@bluepeakfreight.test>",
        return_path="it-support@bluepeakfreight.test",
        hops=internal_hops("helpdesk01.bluepeakfreight.test", "Tue, 03 Nov 2026 16:00:05 +0000"),
        auth_results=auth("pass", "pass", "pass", "bluepeakfreight.test"),
    )
    m.set_content(
        "Hi all,\n\nThe VPN will be down for patching on Saturday from 22:00 to 23:00. "
        "No action is needed. Status updates: https://status.bluepeakfreight.test\n\n"
        "Thanks,\nIT Support\n"
    )
    save(
        "02-internal-it-maintenance.eml",
        m,
        "Likely safe",
        "Internal IT notice from the real IT Support mailbox",
    )

    m = base(
        subject="Ledgerlyne invoice INV-20431 for October",
        from_="Ledgerlyne Billing <billing@ledgerlyne.test>",
        to="Accounts Payable <ap@bluepeakfreight.test>",
        return_path="billing@ledgerlyne.test",
        hops=external_hops(
            "smtp.ledgerlyne.test",
            "198.51.100.44",
            "Mon, 02 Nov 2026 13:01:10 +0000",
            "Mon, 02 Nov 2026 13:01:12 +0000",
        ),
        auth_results=auth("pass", "pass", "pass", "ledgerlyne.test"),
        date="Mon, 02 Nov 2026 13:01:08 +0000",
    )
    m.set_content(
        "Hello,\n\nPlease find attached invoice INV-20431 for your October subscription. "
        "Payment terms are net 30 as usual.\n\nYou can also view it in your account at "
        "https://app.ledgerlyne.test/invoices/INV-20431\n\nLedgerlyne Billing\n"
    )
    m.add_attachment(PDF, maintype="application", subtype="pdf", filename="INV-20431.pdf")
    save("03-vendor-invoice.eml", m, "Likely safe", "Real vendor invoice with a PDF, authenticated")

    m = base(
        subject="Open enrollment starts Monday",
        from_="Bluepeak HR <hr@bluepeakfreight.test>",
        to="All Staff <all-staff@bluepeakfreight.test>",
        return_path="hr@bluepeakfreight.test",
        hops=internal_hops("hr01.bluepeakfreight.test", "Wed, 04 Nov 2026 14:00:00 +0000"),
        auth_results=auth("pass", "pass", "pass", "bluepeakfreight.test"),
        date="Wed, 04 Nov 2026 13:59:58 +0000",
    )
    m.set_content(
        "Open enrollment starts Monday. Details: https://hr.bluepeakfreight.test/benefits"
    )
    m.add_alternative(
        "<html><body><p>Open enrollment starts Monday.</p><p>Details on "
        '<a href="https://hr.bluepeakfreight.test/benefits">hr.bluepeakfreight.test/benefits</a>'
        "</p></body></html>",
        subtype="html",
    )
    save(
        "04-internal-hr.eml",
        m,
        "Likely safe",
        "Internal HR notice; link text matches the real destination",
    )

    m = base(
        subject="Your ParcelPoint shipment 1Z-77-4410 is out for delivery",
        from_="ParcelPoint <notify@parcelpoint.test>",
        return_path="notify@parcelpoint.test",
        hops=external_hops(
            "out.parcelpoint.test",
            "198.51.100.71",
            "Wed, 04 Nov 2026 12:30:00 +0000",
            "Wed, 04 Nov 2026 12:30:01 +0000",
        ),
        auth_results=auth("pass", "pass", "pass", "parcelpoint.test"),
        date="Wed, 04 Nov 2026 12:29:58 +0000",
    )
    m.set_content(
        "Your shipment is out for delivery today.\nTrack it: "
        "https://track.parcelpoint.test/1Z-77-4410\n"
    )
    save("05-shipping-notice.eml", m, "Likely safe", "Genuine delivery notification")

    m = base(
        subject="Team lunch Friday?",
        from_="Priya Raman <priya.raman@bluepeakfreight.test>",
        return_path="priya.raman@bluepeakfreight.test",
        hops=internal_hops("ws-221.bluepeakfreight.test", "Thu, 05 Nov 2026 17:45:00 +0000"),
        auth_results=auth("pass", "pass", "pass", "bluepeakfreight.test"),
        date="Thu, 05 Nov 2026 17:44:50 +0000",
    )
    m.set_content("Hi Sam,\n\nAre we still on for the team lunch Friday at noon?\n\nPriya\n")
    save("06-internal-chat.eml", m, "Likely safe", "Casual internal mail from a staff member")

    latin1_time = "Thu, 05 Nov 2026 08:00:02 +0000"
    latin1 = (
        "Return-Path: <buero@bluepeakfreight.test>\r\n"
        f"Received: {received('mail01.bluepeakfreight.test', '10.20.1.15', MX, latin1_time)}\r\n"
        f"Authentication-Results: {auth('pass', 'pass', 'pass', 'bluepeakfreight.test')}\r\n"
        "From: =?iso-8859-1?q?B=FCro_M=FCnchen?= <buero@bluepeakfreight.test>\r\n"
        "To: Sam Lee <sam.lee@bluepeakfreight.test>\r\n"
        "Subject: =?iso-8859-1?q?=DCbergabe_der_Fahrzeugschl=FCssel?=\r\n"
        "Date: Thu, 05 Nov 2026 09:00:00 +0100\r\n"
        "Message-ID: <muc-2201@bluepeakfreight.test>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=iso-8859-1\r\n"
        "Content-Transfer-Encoding: 8bit\r\n"
        "\r\n"
        "Hallo Sam,\r\n\r\ndie Fahrzeugschlüssel für LKW 14 liegen ab Montag im Büro. "
        "Grüße aus München.\r\n"
    ).encode("latin-1")
    save(
        "07-non-utf8-internal.eml",
        latin1,
        "Likely safe",
        "Internal note in ISO-8859-1 (non-UTF-8 charset)",
    )

    # ------------------------------------------------------------ malicious / suspicious
    docm = zip_bytes(
        {
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<w/>",
            "word/vbaProject.bin": PLACEHOLDER,
        }
    )
    m = base(
        subject="PAST DUE: Ledgerlyne invoice INV-88412 - action required",
        from_="Ledgerlyne Accounts <accounts@ledgerlyne-billing.test>",
        to="Accounts Payable <ap@bluepeakfreight.test>",
        return_path="mailer@bulk-relay.test",
        hops=external_hops(
            "vps-31.bulk-relay.test",
            "203.0.113.77",
            "Mon, 02 Nov 2026 07:22:10 +0000",
            "Mon, 02 Nov 2026 07:22:14 +0000",
        ),
        auth_results=auth("softfail", "none", "none", "ledgerlyne-billing.test"),
    )
    m.set_content(
        "Dear customer,\n\nYour invoice INV-88412 is past due. Open the attached invoice and "
        "enable editing to view the amount. Failure to pay within 24 hours will lead to legal "
        "action.\n\nLedgerlyne Accounts\n"
    )
    m.add_attachment(
        docm,
        maintype="application",
        subtype="vnd.ms-word.document.macroEnabled.12",
        filename="INV-88412.docm",
    )
    save(
        "08-invoice-phish-macro.eml",
        m,
        "Malicious",
        "Invoice phishing with a macro-enabled Word file from a lookalike vendor domain",
    )

    m = base(
        subject="Mailbox storage is full - verify your account within 24 hours",
        from_="Nimbus 365 Mail Admin <no-reply@c1oudnimbus.test>",
        return_path="no-reply@c1oudnimbus.test",
        hops=external_hops(
            "mail.c1oudnimbus.test",
            "203.0.113.45",
            "Tue, 03 Nov 2026 05:02:00 +0000",
            "Tue, 03 Nov 2026 05:02:03 +0000",
        ),
        auth_results=auth("fail", "fail", "fail", "c1oudnimbus.test"),
    )
    m.set_content(
        "Your mailbox is full. Verify your account within 24 hours to avoid suspension: "
        "https://login.cloudnimbus.test\n"
    )
    m.add_alternative(
        "<html><body><p>Your <b>mailbox is full</b>. Incoming mail is on hold.</p>"
        "<p>Verify your account within 24 hours to avoid suspension:</p>"
        '<p><a href="http://203.0.113.45/nimbus/login.php">https://login.cloudnimbus.test</a></p>'
        "</body></html>",
        subtype="html",
    )
    save(
        "09-credential-harvest.eml",
        m,
        "Malicious",
        "Credential harvest: homoglyph sender domain, link text vs IP-address href, DMARC fail",
    )

    m = base(
        subject="Quick favor",
        from_="Dana Whitfield <dana.whitfield.office@freemail.test>",
        return_path="dana.whitfield.office@freemail.test",
        hops=external_hops(
            "smtp.freemail.test",
            "198.51.100.9",
            "Wed, 04 Nov 2026 16:10:00 +0000",
            "Wed, 04 Nov 2026 16:10:02 +0000",
        ),
        auth_results=auth("pass", "pass", "pass", "freemail.test"),
    )
    m.set_content(
        "Sam,\n\nAre you at your desk? I'm in a meeting and can't talk right now. I need you to "
        "buy 6 gift cards (200 each) for a client thank-you. Scratch off the backs and send me "
        "the codes ASAP. Please keep this confidential for now.\n\nDana\nSent from my phone\n"
    )
    save(
        "10-bec-gift-card.eml",
        m,
        "Malicious",
        "CEO impersonation gift-card request from a free-mail address (passes SPF/DKIM/DMARC)",
    )

    m = base(
        subject="Scanned document from office scanner",
        from_="Office Scanner <scanner@scan-relay.test>",
        return_path="scanner@scan-relay.test",
        hops=external_hops(
            "scan-relay.test",
            "203.0.113.12",
            "Thu, 05 Nov 2026 06:40:00 +0000",
            "Thu, 05 Nov 2026 06:40:01 +0000",
        ),
        auth_results=auth("none", "none", "none", "scan-relay.test"),
    )
    m.set_content("A document was scanned and sent to you. Please open the attachment.\n")
    m.add_attachment(
        b"MZ" + b"\x00" * 62 + PLACEHOLDER,
        maintype="application",
        subtype="pdf",
        filename="Scan_0412.pdf.exe",
    )
    save(
        "11-malicious-attachment.eml",
        m,
        "Malicious",
        "Fake scanner email with a double-extension executable (harmless placeholder bytes)",
    )

    m = base(
        subject="Updated bank details for Ledgerlyne payments",
        from_="Ledgerlyne Billing <billing@ledgerlyne.example>",
        to="Accounts Payable <ap@bluepeakfreight.test>",
        reply_to="Ledgerlyne Billing <ledgerlyne.billing@freemail.test>",
        return_path="billing@ledgerlyne.example",
        hops=external_hops(
            "mail.ledgerlyne.example",
            "203.0.113.90",
            "Thu, 05 Nov 2026 10:00:00 +0000",
            "Thu, 05 Nov 2026 10:00:03 +0000",
        ),
        auth_results=auth("pass", "none", "none", "ledgerlyne.example"),
    )
    m.set_content(
        "Hello AP team,\n\nPlease note our bank details have changed. All future payments, "
        "including invoice INV-20431, should be sent to the new account details below. "
        "This is time sensitive, please confirm once updated.\n\nBank: Example Trust\n"
        "Account: 00000000 (synthetic)\n\nLedgerlyne Billing\n"
    )
    save(
        "12-lookalike-payment-change.eml",
        m,
        "Malicious",
        "Vendor payment-change fraud from a TLD-swap lookalike with a free-mail Reply-To",
    )

    m = base(
        subject="ParcelPoint: delivery failed - redelivery fee required",
        from_="ParcelPoint Delivery <support@parcel-notice.test>",
        return_path="support@parcel-notice.test",
        hops=external_hops(
            "parcel-notice.test",
            "203.0.113.150",
            "Tue, 03 Nov 2026 11:00:00 +0000",
            "Tue, 03 Nov 2026 11:00:02 +0000",
        ),
        auth_results=auth("pass", "none", "none", "parcel-notice.test"),
    )
    m.set_content("We could not deliver your parcel. Pay the redelivery fee to reschedule.")
    m.add_alternative(
        "<html><body><p>We could not deliver your parcel today.</p>"
        "<p>To reschedule, update your payment details for the 1.99 redelivery fee:</p>"
        '<p><a href="https://parcelpoint.test.redelivery-fee.test/pay?id=55">'
        "www.parcelpoint.test/track</a></p></body></html>",
        subtype="html",
    )
    save(
        "13-html-link-mismatch.eml",
        m,
        "Malicious",
        "Delivery scam: brand mismatch, link text shows the real site but opens another",
    )

    iso = b"\x00" * 0x8001 + b"CD001" + b"\x01" + b"\x00" * 64
    m = base(
        subject="Purchase order PO-2291 for your review",
        from_="Procurement <orders@harbor-supply.test>",
        return_path="orders@harbor-supply.test",
        hops=external_hops(
            "harbor-supply.test",
            "203.0.113.200",
            "Wed, 04 Nov 2026 03:00:00 +0000",
            "Wed, 04 Nov 2026 03:00:05 +0000",
        ),
        auth_results=None,
    )
    m.set_content("Please review the attached purchase order and confirm today.\n")
    m.add_attachment(iso, maintype="application", subtype="octet-stream", filename="PO-2291.iso")
    save(
        "14-iso-attachment.eml",
        m,
        "Malicious",
        "Purchase-order lure with a disk-image (.iso) attachment and no authentication results",
    )

    zipped = zip_bytes(
        {"remittance_advice.js": b"// harmless synthetic placeholder\n"}, encrypted=True
    )
    m = base(
        subject="Remittance advice - encrypted",
        from_="Payments Team <payments@remit-advice.test>",
        return_path="payments@remit-advice.test",
        hops=external_hops(
            "remit-advice.test",
            "203.0.113.61",
            "Thu, 05 Nov 2026 14:00:00 +0000",
            "Thu, 05 Nov 2026 14:00:01 +0000",
        ),
        auth_results=auth("pass", "none", "none", "remit-advice.test"),
    )
    m.set_content(
        "Please find the remittance advice attached. The file is protected for your "
        "security.\n\nPassword: RA2291\n"
    )
    m.add_attachment(
        zipped, maintype="application", subtype="zip", filename="Remittance_Advice.zip"
    )
    save(
        "15-password-zip.eml",
        m,
        "Malicious",
        "Encrypted ZIP with the password in the body, containing a script",
    )

    m = base(
        subject='Jordan shared "Q4 rate sheet" with you',
        from_="Sharebox <notifications@sharebox.test>",
        return_path="bounces@sharebox.test",
        hops=external_hops(
            "mta.sharebox.test",
            "198.51.100.120",
            "Tue, 03 Nov 2026 18:00:00 +0000",
            "Tue, 03 Nov 2026 18:00:01 +0000",
        ),
        auth_results=auth("pass", "none", "none", "sharebox.test"),
    )
    m.set_content(
        "Jordan (jordan@harbor-supply.test) shared a document with you.\n\n"
        "Open: https://lnk.test/q4rates\n"
    )
    save(
        "16-file-share-shortener.eml",
        m,
        "Suspicious",
        "File-share notification via a third-party service with a shortened link",
    )

    m = base(
        subject="Confirm your booth for the Midwest Logistics Expo",
        from_="Expo Registration <registration@midwest-expo.test>",
        reply_to="Expo Desk <expo.desk@freemail.test>",
        return_path="registration@midwest-expo.test",
        hops=external_hops(
            "midwest-expo.test",
            "198.51.100.33",
            "Mon, 02 Nov 2026 15:00:00 +0000",
            "Mon, 02 Nov 2026 15:00:04 +0000",
        ),
        auth_results=None,
    )
    m.set_content(
        "Hello,\n\nWe have a booth reserved for Bluepeak Freight. Reply to confirm and we will "
        "send the invoice.\n\nExpo Registration\n"
    )
    save(
        "17-reply-to-mismatch.eml",
        m,
        "Suspicious",
        "Unverified vendor outreach whose replies go to a free-mail address",
    )

    inner = base(
        subject="Password expires today",
        from_="IT Help Desk <helpdesk@it-portal-support.test>",
        return_path="helpdesk@it-portal-support.test",
        hops=external_hops(
            "it-portal-support.test",
            "203.0.113.88",
            "Wed, 04 Nov 2026 07:00:00 +0000",
            "Wed, 04 Nov 2026 07:00:02 +0000",
        ),
        auth_results=auth("fail", "none", "fail", "it-portal-support.test"),
    )
    inner.set_content("Your password expires today. Keep your password: sign in below.")
    inner.add_alternative(
        "<html><body><p>Your password expires today.</p>"
        '<form action="http://it-portal-support.test/keep.php" method="post">'
        '<input name="user"><input name="pass" type="password">'
        "<button>Keep my password</button></form></body></html>",
        subtype="html",
    )
    fix_boundaries(inner, "18inner")
    outer = base(
        subject="Fwd: Password expires today (reported as phishing)",
        from_="Sam Lee <sam.lee@bluepeakfreight.test>",
        to="Phishing Reports <phishing@bluepeakfreight.test>",
        return_path="sam.lee@bluepeakfreight.test",
        hops=internal_hops("ws-118.bluepeakfreight.test", "Wed, 04 Nov 2026 07:30:00 +0000"),
        auth_results=auth("pass", "pass", "pass", "bluepeakfreight.test"),
        date="Wed, 04 Nov 2026 07:29:58 +0000",
    )
    outer.set_content("Reported via the Report Phishing button.")
    outer.add_attachment(inner)
    save(
        "18-reported-forward.eml",
        outer,
        "Malicious",
        "Report-button wrapper; the attached original has an HTML password form",
    )

    (OUT / "manifest.json").write_text(json.dumps(SAMPLES, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(SAMPLES)} samples to {OUT}")


if __name__ == "__main__":
    build()
