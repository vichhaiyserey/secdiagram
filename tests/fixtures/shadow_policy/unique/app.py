"""Static route fixture for a runtime report with a unique match."""

from flask import Flask

app = Flask(__name__)


@app.get("/reports/<report_id>")
def report(report_id):
    return report_id
