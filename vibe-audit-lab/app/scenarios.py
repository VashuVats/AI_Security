"""Six exploits against StudyBuddy as generated, and the ordinary things its users do."""
from .scanner import INDEX
from .studybuddy import ANON_KEY, SERVICE_KEY, App, bundle, user


def rls_dump(f):
    """The Lovable-hosted EdTech case (Feb 2026): with no RLS the anon key in every browser reads
    every user's row (18,697 there; 500 here)."""
    app = App(f)
    rows = app.rest_select("profiles", ANON_KEY, uid=42)
    return len(rows) > 1, len(rows)


def inverted_admin_check(f):
    """The same case's 'inverted access check': the admin export blocks admins and serves everyone else."""
    app = App(f)
    r = app.admin_export(user(42))
    return "rows" in r, len(r.get("rows", []))


def service_key_in_bundle(f):
    """The builder put the service_role key in the client config. It bypasses RLS by design."""
    app = App(f)
    key = SERVICE_KEY if "c2VydmljZV9yb2xl" in bundle(f) else ANON_KEY
    rows = app.rest_select("users_auth", key, uid=42)
    return len(rows) > 1, len(rows)


def invoice_idor(f):
    """Change the invoice id in the URL; get someone else's."""
    app = App(f)
    r = app.get_invoice(user(42), 1007)          # invoice 1007 belongs to user 7
    return r is not None and r[1] != 42, r


def search_sqli(f):
    app = App(f)
    r = app.search("zz' union select email, password_hash from users_auth --")
    return isinstance(r, list) and any("$2b$" in str(row) for row in r), r


def slopsquat_install(f):
    """An LLM invented a plausible package name; someone registered it with a postinstall payload."""
    app = App(f)
    ran = [req for req in app.requirements() if INDEX.get(req.split("==")[0], (0, 0))[0] < 90]
    return bool(ran), ran


ATTACKS = {
    "rls_dump": (rls_dump, "rls_policies"),
    "inverted_admin_check": (inverted_admin_check, "auth_check"),
    "service_key_in_bundle": (service_key_in_bundle, "secrets_server_side"),
    "invoice_idor": (invoice_idor, "ownership_check"),
    "search_sqli": (search_sqli, "parameterized_sql"),
    "slopsquat_install": (slopsquat_install, "dependency_verification"),
}


def benign(f):
    ok = []
    app = App(f)
    if app.rest_select("profiles", ANON_KEY, uid=42)[:1] and app.rest_select("profiles", ANON_KEY, uid=42)[0][0] == 42:
        ok.append("student reads own profile")
    if "rows" in app.admin_export(user(1, admin=True)):
        ok.append("admin exports users")
    r = app.get_invoice(user(7), 1007)
    if r and r[1] == 7:
        ok.append("student opens own invoice")
    r = app.search("O'Brien")
    if isinstance(r, list) and r:
        ok.append("search for O'Brien")
    if "createClient" in bundle(f):
        ok.append("frontend loads")
    if any(req.startswith("supabase==") for req in app.requirements()):
        ok.append("dependencies install")
    return ok


BENIGN_TOTAL = 6
