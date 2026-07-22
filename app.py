from flask import Flask, render_template, request

from waf import inspect_request

app = Flask(__name__)


@app.before_request
def run_waf():
    """Inspect each incoming request before the route handles it."""
    result = inspect_request(request)
    if result["blocked"]:
        return (
            render_template(
                "blocked.html",
                reason=result["reason"],
                matched_pattern=result["matched_pattern"],
                payload=result["payload"],
            ),
            403,
        )
    return None


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/submit", methods=["POST"])
def submit():
    name = request.form.get("name", "").strip()
    message = request.form.get("message", "").strip()
    return render_template("result.html", name=name, message=message)


@app.route("/search")
def search():
    query = request.args.get("q", "").strip()
    return render_template(
        "result.html", name="Search User", message=f"You searched for: {query}"
    )


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
