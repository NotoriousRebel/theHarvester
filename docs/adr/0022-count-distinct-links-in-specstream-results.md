# Count distinct links in SpecStream search results

SpecStream's exact-match and site searches can return the same URL with different text. The cap counts the URL once, while distinct snippets or titles may each contain evidence worth parsing.

Changing the requested size between pages can change the set of results each page represents. Keeping it stable and trimming locally preserves continuity. A continuation outside the provider's page window can leave coverage incomplete even in an uncapped run.
