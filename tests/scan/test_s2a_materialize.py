import hashlib
import zipfile

from tests.scan.s1_support import mat

# sha256 of the two materialize_e1 wheels captured on main before any S2a change (step 0).
E1_WHEEL_SHA256 = {
    "langchain_openai-1.1.13-py3-none-any.whl": "4406c1c025feadb281189fb6c414952b2b7822e73108c176eb1edab87d76f1e1",
    "langchain_openai-1.1.14-py3-none-any.whl": "1c4314f87ef62705d400bae3e272836042adfea90d37dba067eb2278f638b24c",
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
