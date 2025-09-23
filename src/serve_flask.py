from flask import Flask, request, jsonify
import pickle
import pandas as pd
import numpy as np

app = Flask(__name__)

# Load the LabelEncoder and XGBoost model
with open('label_encoder.pkl', 'rb') as f:
    label_encoder = pickle.load(f)

with open('xgb_model.pkl', 'rb') as f:
    model = pickle.load(f)

# Define the expected columns
expected_columns = [
    'Dst Port', 'Protocol', 'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts', 
    'TotLen Fwd Pkts', 'TotLen Bwd Pkts', 'Fwd Pkt Len Max', 'Fwd Pkt Len Min', 
    'Fwd Pkt Len Mean', 'Fwd Pkt Len Std', 'Bwd Pkt Len Max', 'Bwd Pkt Len Min', 
    'Bwd Pkt Len Mean', 'Bwd Pkt Len Std', 'Flow Byts/s', 'Flow Pkts/s', 
    'SYN Flag Cnt', 'FIN Flag Cnt', 'RST Flag Cnt', 'PSH Flag Cnt', 'ACK Flag Cnt', 
    'URG Flag Cnt', 'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags', 'Bwd URG Flags', 
    'Fwd Pkts/s', 'Bwd Pkts/s', 'Down/Up Ratio'
]

@app.route('/predict', methods=['POST'])
def predict():
    try:
        # Get JSON data from the request
        data = request.json

        # print("Data received for further analysis:", data)
        
        # Ensure all expected columns are present
        if not all(col in data for col in expected_columns):
            return jsonify({'error': 'Missing required columns in the input data.'}), 400
        
        # Create a DataFrame from the input data
        df = pd.DataFrame([data], columns=expected_columns)
        
        # Convert the DataFrame to a numpy array for prediction
        input_data = df.values
        
        # Make prediction
        prediction = model.predict(input_data)
        
        # Convert prediction back to original label
        predicted_label = label_encoder.inverse_transform(prediction)[0]
        
        # Return the result as JSON
        return jsonify({'prediction': predicted_label})

    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(port=5680)