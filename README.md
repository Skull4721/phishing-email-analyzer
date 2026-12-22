# Phishing Email Analyzer

A help desk analyst can inspect a reported email without following its links or running its attachments. The local web interface and command line read the same `.eml` file and show which details raised the score.

![A synthetic account notice with a mismatched sign-in link and a breakdown of the findings](docs/verdict-malicious.png)

## What the report shows

- **Sender and delivery.** The analyzer compares the display name, From address, reply destination and mail route. It reads authentication claims only from the first Authentication-Results header when the gateway is on the configured list. A saved message alone cannot establish who wrote that header.
- **Links and attachments.** The report compares visible link text with the underlying destination, flags lookalike domains and lists attachment types, sizes and SHA-256 hashes. ZIP inspection reads directory entries without extracting files.
- **Forwarded mail.** For a single attached email, the analyzer scores the wrapper and the original separately. It shows both scores and the findings from the higher-scoring message. Incomplete parsing calls for manual review.

[Message analysis form](docs/home.png) · [Routine newsletter report](docs/verdict-safe.png)

## How the rules performed

The [18 synthetic messages](samples/manifest.json) use a fictional freight company. The analyzer matched 17 of the 18 labels. It flagged the disk image attachment as suspicious, one level below its malicious label. The set illustrates where the rules draw the line. It is too small to establish accuracy on real mail.

The interface runs on the local machine. It makes no external reputation queries. Uploaded files may use temporary storage during analysis. A low score cannot establish that a sender or attachment is safe.
