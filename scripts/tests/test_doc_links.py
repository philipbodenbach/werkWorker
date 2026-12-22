"""Check that every relative Markdown link in the docs points at an existing file and heading.

Scope: `docs/**/*.md` (without `docs/experiments`), `README.md` and `CHANGELOG.md`. A link
`path.md#anchor` must name an existing file, and the anchor must be a heading of that file under
GitHub's slug rules (or an explicit `<a id="...">`). A link that is only `#anchor` is checked
against its own file. External links (`https:`, `mailto:` and so on) are skipped, and so are links
to files that are not Markdown.
"""
from pathlib import Path
import re
import tempfile
import unittest
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
SKIPPED_FOLDERS = (Path('docs/experiments'),)

FENCE = re.compile(r'^\s{0,3}(`{3,}|~{3,})')
HEADING = re.compile(r'^\s{0,3}(#{1,6})[ \t]+(.*?)[ \t]*$')
CLOSING_HASHES = re.compile(r'[ \t]+#+$')
EXPLICIT_ANCHOR = re.compile(r'<a\s+[^>]*?\b(?:id|name)\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
INLINE_LINK = re.compile(r'\]\(\s*(<[^>]*>|[^)\s]+)(?:\s+(?:"[^"]*"|\'[^\']*\'))?\s*\)')
REFERENCE_LINK = re.compile(r'^\s{0,3}\[[^\]]+\]:\s*(<[^>]*>|\S+)')
INLINE_CODE = re.compile(r'(`+)(?:(?!\1).)+?\1')
LINK_TEXT = re.compile(r'\[([^\]]*)\]\([^)]*\)')
SCHEME = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*:')


def slug(text):
    """The GitHub anchor of a heading text, before the numbering of duplicates."""
    text = LINK_TEXT.sub(r'\1', text)
    text = text.replace('`', '')
    text = re.sub(r'<[^>]+>', '', text)
    text = text.replace('*', '')
    out = []
    for char in text.strip().lower():
        if char == ' ':
            out.append('-')
        elif char.isalnum() or char in '_-':
            out.append(char)
    return ''.join(out)


def body_lines(text):
    """The lines of `text` outside fenced code blocks, with their line numbers."""
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        marker = FENCE.match(line)
        if fence is None:
            if marker:
                fence = marker.group(1)[0] * 3
                continue
            yield number, line
        elif marker and marker.group(1).startswith(fence) and line.strip().strip(fence[0]) == '':
            fence = None


def anchors_of(text):
    """Every anchor that a link into this file can name."""
    anchors = set()
    seen = {}
    for _, line in body_lines(text):
        heading = HEADING.match(line)
        if heading:
            base = slug(CLOSING_HASHES.sub('', heading.group(2)))
            count = seen.get(base, 0)
            seen[base] = count + 1
            anchors.add(base if count == 0 else f'{base}-{count}')
        anchors.update(EXPLICIT_ANCHOR.findall(line))
    return anchors


def links_of(text):
    """The link targets of `text` with their line numbers; code is skipped."""
    for number, line in body_lines(text):
        reference = REFERENCE_LINK.match(line)
        if reference:
            yield number, reference.group(1).strip('<>')
            continue
        for found in INLINE_LINK.finditer(INLINE_CODE.sub('', line)):
            yield number, found.group(1).strip('<>')


def markdown_files(root):
    files = [root / 'README.md', root / 'CHANGELOG.md']
    for path in sorted((root / 'docs').rglob('*.md')):
        relative = path.relative_to(root)
        if not any(folder in relative.parents for folder in SKIPPED_FOLDERS):
            files.append(path)
    return [path for path in files if path.is_file()]


def check(root, files=None):
    """The problems of every link, as `file:line: link: reason` strings."""
    problems = []
    cache = {}

    def anchors(path):
        if path not in cache:
            cache[path] = anchors_of(path.read_text(encoding='utf-8'))
        return cache[path]

    for source in files if files is not None else markdown_files(root):
        text = source.read_text(encoding='utf-8')
        for number, target in links_of(text):
            if SCHEME.match(target) or target.startswith('//'):
                continue
            path_part, _, fragment = target.partition('#')
            path_part, fragment = unquote(path_part), unquote(fragment)
            where = f'{source.relative_to(root)}:{number}: {target}'
            if path_part == '':
                destination = source
            else:
                destination = (source.parent / path_part).resolve()
                if destination.suffix.lower() != '.md':
                    continue
                if not destination.is_file():
                    problems.append(f'{where}: the file does not exist')
                    continue
            if fragment and fragment not in anchors(destination):
                problems.append(f'{where}: no heading or anchor "{fragment}" in {destination.name}')
    return problems


class SlugTests(unittest.TestCase):
    def test_github_rules(self):
        cases = {
            'Network approvals': 'network-approvals',
            'sandbox setup, remove and status (Windows)': 'sandbox-setup-remove-and-status-windows',
            '`ww sandbox net`.': 'ww-sandbox-net',
            'Win32k decision': 'win32k-decision',
            'Saving Werk job outputs (`werk.fetch_output`)': 'saving-werk-job-outputs-werkfetch_output',
            'A - B': 'a---b',
            'The [link](x.md) text': 'the-link-text',
            'Über uns': 'über-uns',
        }
        for heading, expected in cases.items():
            with self.subTest(heading=heading):
                self.assertEqual(slug(heading), expected)

    def test_duplicates_are_numbered_and_code_blocks_have_no_headings(self):
        text = '# A\n\n## B\n\n## B\n\n```\n# not a heading\n```\n\n<a id="x_y"></a>\n'
        self.assertEqual(anchors_of(text), {'a', 'b', 'b-1', 'x_y'})


class CheckerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='doc-links-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / 'docs').mkdir()
        (self.root / 'docs/a.md').write_text('# A\n\n## Part one\n')

    def problems(self, text):
        (self.root / 'docs/b.md').write_text(text)
        return check(self.root, [self.root / 'docs/b.md'])

    def test_good_links_pass(self):
        self.assertEqual(
            self.problems('[x](a.md#part-one) [y](a.md) [z](#top) [e](https://e.org/a.md#q)\n\n# Top\n'),
            [],
        )

    def test_a_missing_anchor_and_a_missing_file_fail(self):
        problems = self.problems('[x](a.md#part-two) [y](gone.md#part-one) [z](#nope)\n')
        self.assertEqual(len(problems), 3, problems)
        self.assertIn('no heading or anchor "part-two"', problems[0])
        self.assertIn('the file does not exist', problems[1])
        self.assertIn('no heading or anchor "nope"', problems[2])

    def test_links_in_code_are_not_checked(self):
        self.assertEqual(self.problems('`[x](gone.md)`\n\n```\n[y](gone.md)\n```\n'), [])


class RepositoryLinkTests(unittest.TestCase):
    def test_every_relative_markdown_link_in_the_docs_resolves(self):
        problems = check(ROOT)
        self.assertEqual(problems, [], '\n' + '\n'.join(problems))


if __name__ == '__main__':
    unittest.main()
