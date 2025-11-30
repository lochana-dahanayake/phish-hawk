# Phish-Hawk AI Service 🦅

This is the Python backend for Phish-Hawk V2. It's a simple API that uses a deep learning model to check if an email's text is spam or not.

This project was built to replace the basic keyword-checker in V1 with a much smarter, context-aware AI.

---

### How It Works

The main Phish-Hawk app (built in Java) sends email text to this Python API. The API then:
1.  **Cleans the text:** It makes the text lowercase, removes all punctuation, and removes common "stopwords" (like 'the', 'is', 'a') using the NLTK library.
2.  **Analyzes with a Model:** It feeds the clean text into a trained PyTorch model.
3.  **Returns a Verdict:** It sends back a simple JSON response like `{"label": "SPAM", "confidence_score": 0.99}`.

---

### Model Training Details

-   **Model Type:** Bi-Directional LSTM (Long Short-Term Memory) network.
-   **Dataset:** A combined dataset of over 190,000 real-world spam and ham emails.
-   **Training:** The model was trained for **5 epochs**, achieving over **99% accuracy** on the validation set.
-   **Environment:** The model was trained on an NVIDIA GPU using CUDA.

---

### Tech Stack

-   **Python 3.11**
-   **PyTorch:** For building and training the neural network.
-   **FastAPI:** To create the web server API.
-   **NLTK:** For cleaning the email text before analysis.
-   **Scikit-learn:** For splitting the data.

---

### How to Run It Locally

1.  **Set up the environment:**
    ```
    # Create and activate a virtual environment
    python -m venv .venv
    .\.venv\Scripts\Activate
    ```

2.  **Install libraries:**
    ```
    pip install -r requirements.txt
    ```

3.  **Start the server:**
    ```
    python api.py
    ```
    The API will be running at `http://localhost:5000`.