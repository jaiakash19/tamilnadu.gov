"""CLI: python main.py run complaints.xlsx | export out.xlsx | monitor | adduser NAME ROLE | importbl file.csv SOURCE"""
import getpass
import sys
from app import pipeline, export, monitor, auth, blacklist
from app.db import connect
from app.util import load_cfg


def main(a):
    cfg = load_cfg()
    if not a:
        print(__doc__)
        return
    if a[0] == "run":
        print(pipeline.run(a[1], cfg, progress=lambda i, n, u: print(f"[{i}/{n}] {u}"), do_web="--no-web" not in a, use_llm="--no-llm" not in a))
    elif a[0] == "export":
        print(export.export(connect(cfg), a[1]), "rows exported")
    elif a[0] == "monitor":
        print(monitor.run_once(connect(cfg), cfg))
    elif a[0] == "adduser":
        auth.add_user(cfg, a[1], getpass.getpass("Password: "), a[2] if len(a) > 2 else "analyst")
    elif a[0] == "importbl":
        print(blacklist.import_file(connect(cfg), a[1], a[2], reliability=a[3] if len(a) > 3 else "Medium"), "records imported")
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
