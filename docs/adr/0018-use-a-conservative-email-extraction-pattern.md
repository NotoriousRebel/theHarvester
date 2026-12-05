# Use a conservative email extraction pattern

Unstructured provider text often contains markup. Excluding local-part delimiters such as asterisks and parentheses reduces false positives. Broader character support depends on evidence that extraction improves without increasing false positives.
