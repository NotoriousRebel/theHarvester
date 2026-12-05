# Preserve discovery coverage and evidence

The unit counted against the operator's cap can differ from the unit of evidence. A repeated Outcrawl URL, for example, can carry a different snippet with new evidence. Coverage indicators such as pending OTI Labs enrichment and degraded ScanMalware certificate coverage still matter after some usable results arrive.

## Provider decisions

- DarkEye's products have independent credentials and can index the same leak. Preserve product and category attribution when deduplicating. For Breach House, the record website is stronger scope evidence than a domain mentioned in free text.
- FullHunt domain details have richer evidence than the dedicated subdomain lookup. Hudson Rock's domain and email lookups provide different evidence.
- Mojeek snippets can quote error language, and Serply refusals can arrive in an HTTP success body. Classify the provider's own status separately from retrieved text and HTTP status.
- Profundis credits can arrive before a later error, so credits alone cannot establish coverage. ScanMalware's browser-contact evidence also has a different meaning from a name mentioned in an archive.
- Tomba may return a bare hostname in a website field. It belongs under the same scope filter as an absolute URL.
