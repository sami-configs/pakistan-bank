"""Request-local storage for the hosted demo and local SQLite installation."""
import os
import sqlite3
from threading import Lock

import psycopg
from flask import g
from werkzeug.local import LocalProxy


class Record(tuple):
    """Keep sqlite3.Row's indexed and named lookups for templates and views."""
    def __getitem__(self, key):
        if isinstance(key, str):
            try:
                key = self.fields[key]
            except KeyError:
                raise IndexError(key) from None
        return super().__getitem__(key)

    def keys(self):
        return self.fields.keys()


def record_factory(cursor):
    fields = {col.name: i for i, col in enumerate(cursor.description or ())}

    def make_row(values):
        row = Record(values)
        row.fields = fields
        return row

    return make_row


class PostgresCursor(psycopg.Cursor):
    def execute(self, query, params=None, **kwargs):
        # The app uses fixed SQL with positional SQLite placeholders.
        return super().execute(query.replace("?", "%s"), params, **kwargs)


def get_connection():
    if "db" not in g:
        url = os.environ.get("DATABASE_URL")
        if url:
            g.db = psycopg.connect(
                url, row_factory=record_factory, cursor_factory=PostgresCursor,
                connect_timeout=10, prepare_threshold=None,
            )
        else:
            if os.getenv("VERCEL"):
                raise RuntimeError("Missing DATABASE_URL on Vercel")
            g.db = sqlite3.connect("bankaccount.db")
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def get_cursor():
    if "cursor" not in g:
        g.cursor = get_connection().cursor()
    return g.cursor


conn = LocalProxy(get_connection)
cursor = LocalProxy(get_cursor)
integrity_errors = (sqlite3.IntegrityError, psycopg.IntegrityError)


def configure_storage(app, create_schema, initialize_admin):
    ready = False
    lock = Lock()

    @app.teardown_appcontext
    def close_connection(error):
        g.pop("cursor", None)
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.before_request
    def ensure_schema():
        nonlocal ready
        if ready or not os.getenv("DATABASE_URL") or not app.config.get("DEMO_READY", True):
            return
        with lock:
            if not ready:
                # Serialize first startup across concurrent serverless instances.
                cursor.execute("SELECT pg_advisory_xact_lock(90031742)")
                create_schema(postgres=True)
                initialize_admin()
                conn.commit()
                ready = True

    if not os.getenv("DATABASE_URL") and not os.getenv("VERCEL"):
        with app.app_context():
            create_schema(postgres=False)
            initialize_admin()
            conn.commit()
