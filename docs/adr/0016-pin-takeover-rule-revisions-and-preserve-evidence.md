# Pin takeover rule revisions and preserve evidence

Bundle the reviewed takeover predicates so upstream edits and fetch failures cannot change the evidence checked between runs. The initial revision used provider-gated checks from can-i-take-over-xyz at `5bd4e128` and compound predicates from nuclei-templates at `9090ee10`. The latter is recorded here as historical provenance.

A server's malformed redirect header must not prevent the rest of the observation from being saved. HTTP decoding can produce lone surrogates, so the persisted representation needs a UTF-8-safe location.
