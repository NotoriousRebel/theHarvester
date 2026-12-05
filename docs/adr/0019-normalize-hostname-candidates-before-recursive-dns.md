# Normalize hostname candidates before recursive DNS

A wordlist token can be readable yet form an invalid hostname, such as a label prefixed with an underscore. Checking the constructed hostname before validation preserves DNS query budget for usable names.
