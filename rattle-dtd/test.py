"""Cross-check XML documents with libxml2's independent DTD implementation."""
import itertools
from pathlib import Path
import subprocess
from lxml import etree

from validate import validate

HERE = Path(__file__).resolve().parent
schema = etree.DTD(str(HERE / 'book.dtd'))
count = 0


def compare(xml):
    global count
    parser = etree.XMLParser(strip_cdata=False, resolve_entities=False, no_network=True)
    tree = etree.fromstring(xml, parser)
    expected = schema.validate(tree)
    actual, reason = validate(xml, tree.tag)
    assert actual == expected, (xml, expected, actual, reason, schema.error_log)
    count += 1


compare((HERE / 'book.xml').read_bytes())
for parent in ('book', 'chapter', 'p', 'title', 'br'):
    # Every child below is valid in isolation.
    alphabet = ('<title/>', '<chapter/>', '<p/>', '<br/>', 'snow', ' ')
    for n in range(4):
        for children in itertools.product(alphabet, repeat=n):
            compare(f'<{parent}>{"".join(children)}</{parent}>'.encode())
    for special in ('<!--a-->', '<?a b?>', '<![CDATA[ ]]>', '<![CDATA[]]>', '雪', '&#160;'):
        compare(f'<{parent}>{special}</{parent}>'.encode())

for xml in (b'<book><title/><chapter><br>bad</br></chapter></book>',
            b'<chapter><title/><p>a<br/>b</p><p/></chapter>',
            b'<book><title/><chapter/><chapter/><chapter/></book>',
            b'<chapter><p><br/></p><title/></chapter>',
            b'<title attr="undeclared"/>', b'<p><undeclared/></p>'):
    compare(xml)
print(f'{count} XML verdicts agree with libxml2.')

for malformed in (b'', b'<p>', b'<p/><p/>', b'<p>\xff</p>', b'<p>&e;</p>',
                  b'<!DOCTYPE p SYSTEM "file:///unused"><p/>',
                  b'<!DOCTYPE p [<!ENTITY e "x">]><p>&e;</p>'):
    assert not validate(malformed, 'p')[0]
assert not validate(b'<title/>', 'book')[0]
assert validate(b'<!DOCTYPE p><p>ok</p>', 'p')[0]
for data, code in [(b'', 1), (b'\xff', 2), (b'\0', 2), (b'\1', 2)]:
    result = subprocess.run([HERE / 'build/dtd'], input=data, capture_output=True)
    assert result.returncode == code
print('XML reader, root and wire format checks passed.')
