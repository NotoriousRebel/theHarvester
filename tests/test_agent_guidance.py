import os
import re
import subprocess
from functools import cache
from html import unescape
from pathlib import Path
from urllib.parse import unquote, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
FENCE = re.compile(r'^ {0,3}(`{3,}|~{3,})(.*)$')
CODE_SPAN = re.compile(r'(`+)(?!`)(.+?)(?<!`)\1(?!`)')
DESTINATION = r'<([^>\n]*)>|((?:\\.|\([^()\n]*\)|[^\s()<>\\])+)'  # angle-delimited or bare
INLINE_LINK = re.compile(r'(?<!\\)\]\(\s*(?:' + DESTINATION + r')(?=\s|\))')
REFERENCE = re.compile(r'^ {0,3}\[[^\]]+\]:[ \t]*(?:' + DESTINATION + r')(?=\s|$)')
HEADING = re.compile(r'^ {0,3}#{1,6}[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$')
SETEXT_UNDERLINE = re.compile(r'^ {0,3}(?:=+|-+)[ \t]*$')
HTML_ANCHOR = re.compile(r"""<(?:a|span)\b[^>]*?\s(?:id|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)


@cache
def markdown_lines(path: Path) -> list[str]:
    """Keep line positions and omit fenced examples and HTML comments."""
    contents = re.sub(r'<!--.*?-->', lambda match: '\n' * match[0].count('\n'), path.read_text(encoding='utf-8'), flags=re.DOTALL)
    result = []
    opener = ''
    for line in contents.splitlines():
        fence = FENCE.match(line)
        if opener:
            if fence and fence[1].startswith(opener) and not fence[2].strip():
                opener = ''
            result.append('')
        elif fence:
            opener = fence[1]
            result.append('')
        else:
            result.append(line)
    return result


def link_targets(line: str) -> list[str]:
    # Keep a code span's brackets inert while leaving backticked link labels usable.
    line = CODE_SPAN.sub('', line)
    targets = INLINE_LINK.findall(line)
    if match := REFERENCE.match(line):
        targets.append(match.groups())
    return [unescape(angle or bare or '') for angle, bare in targets]


@cache
def anchors(path: Path) -> set[str]:
    used = set()
    previous_line = ''
    for line in markdown_lines(path):
        used.update(HTML_ANCHOR.findall(line))
        if match := HEADING.match(line):
            heading = match[1]
        elif previous_line.strip() and SETEXT_UNDERLINE.fullmatch(line):
            heading = previous_line.strip()
        else:
            previous_line = line
            continue
        previous_line = ''
        heading = re.sub(r'!?\[([^\]]+)\](?:\([^)]*\)|\[[^\]]*\])', r'\1', heading)
        heading = unescape(re.sub(r'<[^>]+>', '', heading)).lower()
        slug = ''.join(character for character in heading.replace(' ', '-') if character.isalnum() or character in '-_')
        candidate = slug
        suffix = 1
        while candidate in used:
            candidate = f'{slug}-{suffix}'
            suffix += 1
        used.add(candidate)
    return used


def local_target_error(repo: Path, source: Path, link: str, tracked: set[Path] | None = None) -> str | None:
    # Only repository links are checked. Other URL schemes and network paths are offline.
    try:
        target = urlsplit(re.sub(r'\\([!-/:-@[-`{-~])', r'\1', link))
    except ValueError:
        return 'invalid link destination'
    if target.scheme or target.netloc:
        return None
    path = unquote(target.path)
    if not path:
        destination = source
    elif path.startswith('/'):
        destination = repo / path.lstrip('/')
    else:
        destination = source.parent / path
    destination = Path(os.path.abspath(destination))
    if not destination.is_relative_to(repo):
        return 'outside the checkout'
    wiki_root = repo / 'docs/wiki'
    if (
        (not destination.exists() or (tracked is not None and destination not in tracked))
        and source.is_relative_to(wiki_root)
        and destination.is_relative_to(wiki_root)
        and destination.suffix.lower() != '.md'
    ):
        wiki_page = destination.with_name(f'{destination.name}.md')
        if wiki_page.exists() and (tracked is None or wiki_page in tracked):
            destination = wiki_page
    if not destination.resolve().is_relative_to(repo):
        return 'outside the checkout'
    if not destination.exists():
        return 'missing path'
    if tracked is not None and destination not in tracked:
        return 'untracked path'
    if target.fragment and destination.suffix.lower() == '.md' and unquote(target.fragment) not in anchors(destination):
        return 'missing heading or anchor'
    return None


def tracked_paths(repo: Path) -> set[Path] | None:
    if not (repo / '.git').exists():
        return None
    result = subprocess.run(('git', 'ls-files', '-z'), cwd=repo, capture_output=True, check=True)
    files = {repo / os.fsdecode(name) for name in result.stdout.split(b'\0') if name}
    # Git stores files. Their ancestor directories can be valid Markdown destinations too.
    directories = {parent for path in files for parent in path.parents if parent.is_relative_to(repo)}
    return files | directories


def repository_markdown(repo: Path, tracked: set[Path] | None) -> list[Path]:
    if tracked is None:
        return [*repo.glob('*.md'), *(repo / 'docs').rglob('*.md'), *(repo / '.github').rglob('*.md')]
    return [
        path
        for path in tracked
        if path.suffix.lower() == '.md'
        and (path.parent == repo or path.is_relative_to(repo / 'docs') or path.is_relative_to(repo / '.github'))
        and path.is_file()
    ]


def test_repository_documentation_relative_links_resolve() -> None:
    tracked = tracked_paths(REPO_ROOT)
    docs = repository_markdown(REPO_ROOT, tracked)
    broken = []
    for source in sorted(docs):
        for number, line in enumerate(markdown_lines(source), start=1):
            for link in link_targets(line):
                if error := local_target_error(REPO_ROOT, source, link, tracked):
                    broken.append(f'{source.relative_to(REPO_ROOT).as_posix()}:{number}: {link} ({error})')
    assert not broken, 'Broken repository documentation links:\n' + '\n'.join(broken)


def test_markdown_links_support_wiki_pages_references_and_fragments(tmp_path: Path) -> None:
    wiki = tmp_path / 'docs/wiki'
    wiki.mkdir(parents=True)
    source = wiki / 'Home.md'
    page = wiki / 'Moving-from-4.11-to-5.0.md'
    page.write_text('## Heading with `code`\n## Repeated\n## Repeated\n', encoding='utf-8')
    source.write_text(
        '[Wiki](Moving-from-4.11-to-5.0#heading-with-code)\n'
        '[Reference]: <Moving-from-4.11-to-5.0.md#repeated-1>\n'
        '[Missing](Missing.md)\n'
        '[Stale](Moving-from-4.11-to-5.0#old-heading)\n'
        '```md\n[Example](example.md)\n```\n'
        '`[Example](inline.md)`\n',
        encoding='utf-8',
    )

    targets = [link for line in markdown_lines(source) for link in link_targets(line)]
    assert [local_target_error(tmp_path, source, link) for link in targets] == [
        None,
        None,
        'missing path',
        'missing heading or anchor',
    ]


def test_checkout_link_check_excludes_untracked_sources_but_rejects_links_to_them(tmp_path: Path) -> None:
    docs = tmp_path / 'docs'
    docs.mkdir()
    source = docs / 'Guide.md'
    source.write_text('[Local work](Draft.md)\n[Documentation folder](.)\n', encoding='utf-8')
    draft = docs / 'Draft.md'
    draft.write_text('[Missing](nowhere.md)\n', encoding='utf-8')
    historical = tmp_path / 'review-artifacts/OLD.md'
    historical.parent.mkdir()
    historical.write_text('[Missing](earlier-version.md)\n', encoding='utf-8')

    assert tracked_paths(tmp_path) is None
    assert set(repository_markdown(tmp_path, None)) == {source, draft}

    subprocess.run(('git', 'init', '-q'), cwd=tmp_path, check=True)
    subprocess.run(('git', 'add', '--', 'docs/Guide.md', 'review-artifacts/OLD.md'), cwd=tmp_path, check=True)
    tracked = tracked_paths(tmp_path)
    assert repository_markdown(tmp_path, tracked) == [source]
    assert local_target_error(tmp_path, source, 'Draft.md', tracked) == 'untracked path'
    assert local_target_error(tmp_path, source, '.', tracked) is None

    subprocess.run(('git', 'add', '--', 'docs/Draft.md'), cwd=tmp_path, check=True)
    assert local_target_error(tmp_path, source, 'Draft.md', tracked_paths(tmp_path)) is None
