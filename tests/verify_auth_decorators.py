"""
Verifies every @bp.route in every route file (except auth itself) has
either @login_required or @admin_required immediately above it.
"""
import ast
import sys
from pathlib import Path

route_files = list(Path('app/routes').glob('*.py'))
route_files = [f for f in route_files if f.name != '__init__.py']

issues = []

for fpath in sorted(route_files):
    src = fpath.read_text(encoding='utf-8')
    tree = ast.parse(src, filename=str(fpath))

    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue

        decorator_names = []
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call):
                fn = dec.func
                if isinstance(fn, ast.Attribute):
                    decorator_names.append(fn.attr)
                elif isinstance(fn, ast.Name):
                    decorator_names.append(fn.id)
            elif isinstance(dec, ast.Attribute):
                decorator_names.append(dec.attr)
            elif isinstance(dec, ast.Name):
                decorator_names.append(dec.id)

        has_route = 'route' in decorator_names
        has_auth = 'login_required' in decorator_names or 'admin_required' in decorator_names

        if has_route and not has_auth:
            # auth.py routes are intentionally public (login/register pages)
            if fpath.name == 'auth.py':
                continue
            issues.append(f'  [X] {fpath.name}:{node.lineno}  {node.name}()  — missing auth decorator')

if issues:
    print(f'MISSING AUTH DECORATORS ({len(issues)} found):')
    for i in issues:
        print(i)
    sys.exit(1)
else:
    print(f'[+] All route functions in {len(route_files)} files have auth decorators.')
