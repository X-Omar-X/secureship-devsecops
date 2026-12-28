from flask import Flask, jsonify
import os
app = Flask(__name__)

@app.route("/")
def home():
    return jsonify({
        "message": "Welcome to SecureShip",
        "service": "SecureShip API"
    })

@app.route("/health")
def health():
    return jsonify({"status": "healthy"})

# The findings API is opt-in: without DATABASE_URL the app serves only the
# two routes above and needs no database.
if os.getenv("DATABASE_URL"):
    from api import register_api

    register_api(app, os.environ["DATABASE_URL"])

if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "127.0.0.1")
    app.run(host=host, port=5000)