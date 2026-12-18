"""Static route fixture for a runtime report with two candidate handlers."""

from flask import Flask

app = Flask(__name__)


@app.get("/reports/<report_id>")
def report_by_id(report_id):
    return report_id


@app.get("/reports/<slug>")
def report_by_slug(slug):
    return slug
