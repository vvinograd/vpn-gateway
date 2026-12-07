import ast, builtins, sys
src=open(sys.argv[1]).read(); t=ast.parse(src)
defined=set(dir(builtins))
for n in ast.walk(t):
    if isinstance(n,(ast.FunctionDef,ast.ClassDef,ast.AsyncFunctionDef)): defined.add(n.name); [defined.add(a.arg) for a in ast.walk(n.args) if isinstance(a,ast.arg)] if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) else None
    elif isinstance(n,ast.Name) and isinstance(n.ctx,(ast.Store,ast.Del)): defined.add(n.id)
    elif isinstance(n,(ast.Import,ast.ImportFrom)):
        for a in n.names: defined.add((a.asname or a.name).split('.')[0])
    elif isinstance(n,ast.arg): defined.add(n.arg)
    elif isinstance(n,ast.ExceptHandler) and n.name: defined.add(n.name)
    elif isinstance(n,ast.Global): defined.update(n.names)
bad={}
for n in ast.walk(t):
    if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Load) and n.id not in defined: bad.setdefault(n.id,n.lineno)
print(bad)
