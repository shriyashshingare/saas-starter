"""CLI: `saas-starter serve [--port 8000]` and `saas-starter plans`."""
import argparse


def main() -> None:
    ap = argparse.ArgumentParser(prog="saas-starter")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    sub.add_parser("plans")
    a = ap.parse_args()
    if a.cmd == "serve":
        import uvicorn
        uvicorn.run("saaskit.api:app", host=a.host, port=a.port)
    else:
        from .api import PLANS
        for name, limits in PLANS.items():
            print(f"{name:<11} " + "  ".join(f"{k}={v:,}" for k, v in limits.items()))


if __name__ == "__main__":
    main()
