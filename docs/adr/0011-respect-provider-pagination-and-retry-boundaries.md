# Respect provider pagination and retry boundaries

Provider page windows, quotas, and deadlines bound coverage independently of the requested result count. A provider ceiling can leave an uncapped run incomplete. Saved outcomes distinguish that boundary from exhaustion.

## Provider windows

Pages and distinct evidence are different units. A Common Crawl ZipNum page can contain many captures of one host, so truncating captures early reduces coverage. DarkEye's short pages can omit entries with missing metadata, and new records can shift the page boundary. Netlas estimates merit room for undercounting. Outcrawl's ranked windows can hide additional hits, and overlap can still cost a row. Adapters own their actual limits and cursor handling.

## Pacing and interruptions

Provider pacing remains in effect when the implementation changes transport, as with the asynchronous Shodan client. An explicit retry signal, such as a Hudson Rock 429, carries more information than a missing response from shared transport. GitHub's fallback wait and provider-directed deadlines still fit within a finite conversation.
