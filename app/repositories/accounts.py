"""Authentication and admin access through the restricted database routines."""
from psycopg.rows import dict_row


def actor(conn):
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("SELECT * FROM vulndesk_auth.actor()").fetchone()


def register(conn, fields):
    return conn.execute("SELECT vulndesk_auth.register(%s,%s,%s,%s)", fields).fetchone()[0]


def login_record(conn, username):
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("SELECT * FROM vulndesk_auth.login_record(%s)", (username,)).fetchone()


def finish_login(conn, user_id, success, digest):
    return conn.execute("SELECT vulndesk_auth.finish_login(%s,%s,%s)", (user_id,success,digest)).fetchone()[0]


def list_users(conn):
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("SELECT * FROM vulndesk_auth.admin_users()").fetchall()


def list_teams(conn):
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("SELECT team_id,name FROM public.team ORDER BY name,team_id").fetchall()


def change_user(conn, user_id, role, team_id, active):
    conn.execute("SELECT vulndesk_auth.admin_change_user(%s,%s,%s,%s)", (user_id,role,team_id,active))


def delete_user(conn, user_id):
    conn.execute("SELECT vulndesk_auth.admin_delete_user(%s)", (user_id,))


def create_team(conn, name):
    conn.execute("SELECT vulndesk_auth.admin_create_team(%s)", (name,))


def rename_team(conn, team_id, name):
    conn.execute("SELECT vulndesk_auth.admin_rename_team(%s,%s)", (team_id,name))


def delete_team(conn, team_id):
    conn.execute("SELECT vulndesk_auth.admin_delete_team(%s)", (team_id,))
