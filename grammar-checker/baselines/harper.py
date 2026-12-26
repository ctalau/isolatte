"""In-process, plain-text Harper baseline. Reuse an instance per worker."""

from collections.abc import Iterable

from harper import Dialect, Language, Linter, SuggestionKind


class Harper:
    def __init__(self, words: Iterable[str] = ()):
        self.linter = Linter(Dialect.AMERICAN)
        self.add_words(words)

    def add_words(self, words: Iterable[str]) -> None:
        """Batch changes. Importing words rebuilds Harper's local dictionary."""
        additions = list(words)
        if additions:
            self.linter.import_words(additions)

    def check(self, text: str) -> list[dict]:
        edits = []
        groups = self.linter.organized_lints(text, language=Language.PLAINTEXT)
        for rule, issues in groups.items():
            for issue in issues:
                if not issue.suggestion_count:
                    continue
                suggestion = issue.suggestions[0]
                start, end = issue.span.start, issue.span.end
                if suggestion.kind == SuggestionKind.INSERT_AFTER:
                    start = end
                # REMOVE carries an empty replacement in the Python binding.
                replacement = suggestion.replacement_text
                if text[start:end] != replacement:
                    edits.append(
                        {
                            "start": start,
                            "end": end,
                            "replacement": replacement,
                            "message": issue.message,
                            "rule": rule,
                        }
                    )
        return sorted(edits, key=lambda e: (e["start"], e["end"], e["rule"]))
