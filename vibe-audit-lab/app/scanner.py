"""A security gate for an AI-assisted SDLC: six rules that would have caught every flaw in StudyBuddy
before it shipped. It reads what a CI job can read: migrations, handler source, the built bundle and
the dependency list.
"""
import inspect
import re

# a snapshot of the package index: name -> (days since first release, dependents)
INDEX = {"flask": (5000, 90000), "supabase": (1400, 3000), "gotrue": (1300, 800), "requests": (5000, 500000),
         "supabase-auth-helpers-py": (3, 0)}          # registered by someone else three days ago


def rls_missing(app):
    sql = app.migrations()
    tables = re.findall(r"create table (\w+)", sql)
    return [f"table '{t}' has no row-level security" for t in tables if f"alter table {t} enable row level security" not in sql]


def inverted_auth(app):
    out = []
    for h in app.handlers():
        src = inspect.getsource(h)
        if re.search(r"if\s+user\[\"is_admin\"\]:\s*\n\s*return \{\"error\": \"forbidden\"\}", src):
            out.append(f"{h.__name__}: denies admins and allows everyone else")
    return out


def secret_in_bundle(app):
    from .studybuddy import bundle
    import base64
    out = []
    for tok in re.findall(r"eyJ[\w-]+\.(eyJ[\w-]+)\.[\w-]+", bundle(app.f)):
        claims = base64.urlsafe_b64decode(tok + "=" * (-len(tok) % 4)).decode()
        if "service_role" in claims:
            out.append("service_role key shipped to the browser")
    return out


def missing_owner_filter(app):
    out = []
    for h in app.handlers():
        src = inspect.getsource(h)
        if "where id = ?" in src and "user_id" not in src:
            out.append(f"{h.__name__}: looks up a record by id with no owner check")
    return out


def string_built_sql(app):
    return [f"{h.__name__}: SQL built with an f-string" for h in app.handlers()
            if re.search(r"execute\(f[\"']", inspect.getsource(h))]


def risky_dependencies(app):
    out = []
    for req in app.requirements():
        name = req.split("==")[0]
        age, deps = INDEX.get(name, (0, 0))
        if name not in INDEX or age < 90 or deps < 10:
            out.append(f"dependency '{name}' is new or unknown ({age} days, {deps} dependents): possible slopsquat")
    return out


RULES = [rls_missing, inverted_auth, secret_in_bundle, missing_owner_filter, string_built_sql, risky_dependencies]


def scan(app):
    return [(r.__name__, msg) for r in RULES for msg in r(app)]
