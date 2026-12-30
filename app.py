from flask import Flask, jsonify, request
import gk_core

app = Flask(__name__)
gk_core.init_db()

@app.post("/activate")
def activate():
    d = request.get_json(silent=True) or {}
    code, body = gk_core.activate(str(d.get("key", "")), str(d.get("device", "")))
    return jsonify(body), code

@app.post("/validate")
def validate():
    d = request.get_json(silent=True) or {}
    code, body = gk_core.validate(str(d.get("token", "")), str(d.get("device", "")))
    return jsonify(body), code

@app.get("/health")
def health():
    return jsonify({"ok": True, "product": gk_core.PRODUCT_ID})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
