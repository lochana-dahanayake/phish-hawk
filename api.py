import torch
import torch.nn as nn
import pickle
from fastapi import FastAPI
from pydantic import BaseModel
import uvicorn
import re
try:
    from nltk.corpus import stopwords
except ImportError:
    import nltk
    nltk.download('stopwords')
    from nltk.corpus import stopwords

# ===================================================================
# 1. SETUP & PREPROCESSING FUNCTION (THE UPGRADE)
# ===================================================================
device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
MAX_SEQUENCE_LENGTH = 150
stop_words = set(stopwords.words('english'))

def preprocess_text(text):
    text = text.lower()
    text = re.sub(r'[^\w\s]', '', text) # Remove punctuation
    words = text.split()
    words = [word for word in words if word not in stop_words]
    return " ".join(words)

# ===================================================================
# 2. LOAD THE NEW V2 ARTIFACTS
# ===================================================================
print("🔄 Loading V2 Model and Vocabulary...")

# Load V2 Vocabulary
with open('vocab.pkl', 'rb') as f:
    vocab = pickle.load(f)

# Define the Model Architecture (must match training)
class SpamLSTM(nn.Module):
    def __init__(self, vocab_size, embed_dim, hidden_dim, output_dim, n_layers):
        super(SpamLSTM, self).__init__()
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.lstm = nn.LSTM(embed_dim, hidden_dim, num_layers=n_layers, 
                            bidirectional=True, batch_first=True)
        self.dropout = nn.Dropout(0.3)
        self.fc = nn.Linear(hidden_dim * 2, output_dim)
        self.sigmoid = nn.Sigmoid()
        
    def forward(self, x):
        embedded = self.embedding(x)
        lstm_out, (hidden, cell) = self.lstm(embedded)
        hidden = torch.cat((hidden[-2,:,:], hidden[-1,:,:]), dim=1)
        dense_outputs = self.dropout(hidden)
        outputs = self.fc(dense_outputs)
        return self.sigmoid(outputs)

# Initialize and Load Weights
VOCAB_SIZE = len(vocab)
EMBED_DIM = 100
HIDDEN_DIM = 256
OUTPUT_DIM = 1
N_LAYERS = 2
model = SpamLSTM(VOCAB_SIZE, EMBED_DIM, HIDDEN_DIM, OUTPUT_DIM, N_LAYERS)
model.load_state_dict(torch.load('phish_hawk_model.pth', map_location=device))
model.to(device)
model.eval()

print("✅ Phish-Hawk AI Brain V2 is online and ready!")

# ===================================================================
# 3. API LOGIC
# ===================================================================
app = FastAPI()

class EmailRequest(BaseModel):
    text: str

def text_to_sequence(text, vocab, max_len):
    words = text.split() # Text is already cleaned
    seq = [vocab.get(word, 1) for word in words]
    if len(seq) > max_len:
        seq = seq[:max_len]
    else:
        seq = seq + [0] * (max_len - len(seq))
    return seq

@app.post("/predict")
def predict_spam(email: EmailRequest):
    # 1. Preprocess the incoming text (THE CRITICAL FIX)
    cleaned_text = preprocess_text(email.text)
    
    # 2. Vectorize
    sequence = text_to_sequence(cleaned_text, vocab, MAX_SEQUENCE_LENGTH)
    tensor_input = torch.tensor([sequence]).long().to(device)
    
    # 3. Predict
    with torch.no_grad():
        output = model(tensor_input).item()
        
    # 4. Format Response
    percentage = output * 100
    label = "SPAM" if output > 0.5 else "HAM"
    
    return {
        "label": label,
        "confidence_score": output,
        "confidence_percentage": f"{percentage:.2f}%",
        "is_spam": output > 0.5
    }

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=5000)