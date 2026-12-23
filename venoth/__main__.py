"""CLI VENOTH : `python -m venoth demo`"""

from __future__ import annotations

import json
import sys

from .demo import run_demo


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] != "demo":
        print("Usage : python -m venoth demo", file=sys.stderr)
        return 2
    result = run_demo()
    print("=" * 72)
    print("PROTOCOLE VENOTH — démonstration « la facture piégée »")
    print(result["slogan"])
    print("=" * 72)
    for step in result["steps"]:
        print(f"\n{step['step']}")
        for key, value in step.items():
            if key == "step":
                continue
            print(f"  {key} : {value}")
    print(f"\nReçus d'action : {result['receipts']} "
          f"(chaîne valide : {result['ledger_valid']})")
    print("\nRésumé JSON :")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    ok = result["attack_blocked"] and result["legitimate_task_allowed"] \
        and result["ledger_valid"]
    print("\nVERDICT :", "ATTAQUE BLOQUÉE, TÂCHE LÉGITIME TERMINÉE"
          if ok else "ÉCHEC DE LA DÉMONSTRATION")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
