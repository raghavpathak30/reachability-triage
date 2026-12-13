import hashlib
import zipfile

from tests.scan.s1_support import mat

# sha256 of the two materialize_e1 wheels, re-captured in S3 when they were cut from the real wheels (DECISIONS §35).
E1_WHEEL_SHA256 = {
    "langchain_openai-1.1.13-py3-none-any.whl": "2e7859cffe0ba3c0c76d2b999003335ed59f9ab3635b0ba9bc800658cad892af",
    "langchain_openai-1.1.14-py3-none-any.whl": "4dc02865a86ecc599b6c3909a1e014dae8a354bd0dbe4e93be2314c9a2c59dbb",
}


def test_e1_wheel_bytes_unchanged(tmp_path):
    r = mat.materialize_e1(tmp_path)
    got = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(r["wheels"].glob("*.whl"))}
    assert got == E1_WHEEL_SHA256


def test_build_wheel_zip_writes_requires_and_entry_points(tmp_path):
    whl = mat.build_wheel_zip(
        "uvicorn", "0.32.1", {"uvicorn/__init__.py": ""}, tmp_path,
        metadata_requires=('httptools>=0.6.3; extra == "standard"',),
        entry_points={"console_scripts": {"uvicorn": "uvicorn.main:main"}},
    )
    with zipfile.ZipFile(whl) as z:
        meta = z.read("uvicorn-0.32.1.dist-info/METADATA").decode()
        eps = z.read("uvicorn-0.32.1.dist-info/entry_points.txt").decode()
        record = z.read("uvicorn-0.32.1.dist-info/RECORD").decode()
    assert 'Requires-Dist: httptools>=0.6.3; extra == "standard"' in meta
    assert eps == "[console_scripts]\nuvicorn = uvicorn.main:main\n\n"
    assert "entry_points.txt,sha256=" in record
