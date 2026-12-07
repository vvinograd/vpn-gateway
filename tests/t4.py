import io,contextlib
with contextlib.redirect_stdout(io.StringIO()):
    exec(open('t2.py').read())
t,kb=press('status'); print(t[:2500])
