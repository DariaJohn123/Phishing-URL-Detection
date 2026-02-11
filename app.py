from flask import Flask, render_template, request, jsonify
import pickle

app = Flask(__name__)

# Load ML model
model = pickle.load(open("model/phishing_model.pkl", "rb"))
vectorizer = pickle.load(open("model/vectorizer.pkl", "rb"))

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json()
    url = data["url"]

    # ML prediction
    url_vector = vectorizer.transform([url])
    confidence = model.predict_proba(url_vector)[0][1]

    # Rule-based keywords
    suspicious_keywords = [
        "free", "gift", "login", "verify", "update",
        "secure", "account", "bank", "paypal", "alert"
    ]

    # Hybrid decision logic
    if any(word in url.lower() for word in suspicious_keywords):
        prediction = 1
    elif confidence > 0.3:   # lowered ML threshold
        prediction = 1
    else:
        prediction = 0

    return jsonify({
        "status": "Phishing" if prediction == 1 else "Safe",
        "confidence": round(confidence * 100, 2)
    })

if __name__ == "__main__":
    app.run(debug=True)
