#!/usr/bin/env python
# coding: utf-8

# In[1]:


# import libraries
import numpy as np # linear algebra
import pandas as pd # data processing, CSV file I/O
import os, re, time, math, tqdm, itertools
import matplotlib.pyplot as plt
import seaborn as sns
import plotly.express as px
import plotly.offline as pyo

import warnings
warnings.simplefilter(action='ignore', category=FutureWarning)


# In[2]:


from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report


# In[3]:


# %%time
# load the data into memory
# network_data = pd.read_csv('02-14-2018.csv')


# In[4]:


PATHS = [
    '02-14-2018.csv',
    '02-15-2018.csv',
    # '02-16-2018.csv',
    # '02-20-2018.csv',
    '02-21-2018.csv'
    # '02-22-2018.csv',
    # '02-23-2018.csv',
    # '02-28-2018.csv'
    # '03-01-2018.csv',
    # '03-02-2018.csv'
]

network_data = pd.read_csv(PATHS[0])
for i in range(1,len(PATHS)):
    temp = pd.read_csv(PATHS[i])
    network_data = pd.concat([network_data,temp])


# In[5]:


network_data.head()


# In[6]:


network_data.info()


# In[7]:


# check the shape of data
network_data.shape


# In[8]:


# check the number of rows and columns
print('Number of Rows (Samples): %s' % str((network_data.shape[0])))
print('Number of Columns (Features+Label): %s' % str((network_data.shape[1])))


# In[9]:


# check the columns in data
network_data.columns


# In[10]:


# check the number of values for labels
network_data['Label'].value_counts()


# In[11]:


# make a plot number of labels
colors = sns.color_palette("hsv", len(network_data['Label'].unique()))

# Set up the figure and axes
sns.set(rc={'figure.figsize':(12, 6)})
sns.set_theme()

# Create the count plot with custom colors
ax = sns.countplot(x='Label', data=network_data, palette=colors)

# Rotate the x labels
plt.xticks(rotation=45, ha='right')

# Set the axis labels
ax.set(xlabel='Attack Type', ylabel='Number of Attacks')

# Show the plot
plt.show()


# In[12]:


# check for some null or missing values in our dataset
network_data.isna().sum().to_numpy()


# In[13]:


# drop null or missing columns
cleaned_data = network_data.dropna()
cleaned_data.isna().sum().to_numpy()


# In[14]:


feature_data = cleaned_data.drop(labels=['Label', 'Timestamp'], axis=1)
# feature_data.columns.to_series()[np.isinf(feature_data).any()]


# In[15]:


feature_data.columns.to_series()[np.isinf(feature_data).any()]


# In[16]:


# replace inf
m = cleaned_data.loc[cleaned_data['Flow Byts/s'] != np.inf,'Flow Byts/s'].max()
cleaned_data['Flow Byts/s'].replace(np.inf,m,inplace=True)

m = cleaned_data.loc[cleaned_data['Flow Pkts/s'] != np.inf,'Flow Pkts/s'].max()
cleaned_data['Flow Pkts/s'].replace(np.inf,m,inplace=True)


# In[17]:


# encode the column labels
label_encoder = LabelEncoder()
cleaned_data['Label']= label_encoder.fit_transform(cleaned_data['Label'])
cleaned_data['Label'].unique()


# In[18]:


# check for encoded labels
cleaned_data['Label'].value_counts()


# In[19]:


real_time_features_list = [
    'Dst Port', 'Protocol',
    'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts', 'TotLen Fwd Pkts', 'TotLen Bwd Pkts',
    'Fwd Pkt Len Max', 'Fwd Pkt Len Min', 'Fwd Pkt Len Mean', 'Fwd Pkt Len Std',
    'Bwd Pkt Len Max', 'Bwd Pkt Len Min', 'Bwd Pkt Len Mean', 'Bwd Pkt Len Std',
    'Flow Byts/s', 'Flow Pkts/s',
    'SYN Flag Cnt', 'FIN Flag Cnt', 'RST Flag Cnt', 'PSH Flag Cnt', 'ACK Flag Cnt',
    'URG Flag Cnt', 'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags', 'Bwd URG Flags',
    'Fwd Pkts/s', 'Bwd Pkts/s',
    'Down/Up Ratio'
]


# In[20]:


X = cleaned_data.drop(labels=['Label', 'Timestamp'], axis=1)


# In[21]:


X = X[real_time_features_list]


# In[22]:


y = cleaned_data['Label']


# In[23]:


# Split the dataset into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)


# In[24]:


### RandomForest Classifier
# Initialize and train the RandomForest model
rf_model = RandomForestClassifier(n_estimators=100, random_state=42)
rf_model.fit(X_train, y_train)


# In[25]:


# Make predictions
rf_predictions = rf_model.predict(X_test)

# Evaluate the model
rf_accuracy = accuracy_score(y_test, rf_predictions)
rf_precision = precision_score(y_test, rf_predictions, average='weighted')
rf_recall = recall_score(y_test, rf_predictions, average='weighted')
rf_f1 = f1_score(y_test, rf_predictions, average='weighted')

print("RandomForest Classifier Metrics:")
print(f"Accuracy: {rf_accuracy}")
print(f"Precision: {rf_precision}")
print(f"Recall: {rf_recall}")
print(f"F1 Score: {rf_f1}")
print("\nClassification Report:\n", classification_report(y_test, rf_predictions))


# In[27]:


# Confusion Matrix for RandomForest
rf_cm = confusion_matrix(y_test, rf_predictions)

# Map encoded labels back to original labels
unique_labels = np.unique(y_test)

# Inverse transform the unique labels
original_labels = label_encoder.inverse_transform(unique_labels)

# Plotting the Confusion Matrix with original labels
plt.figure(figsize=(8, 6))
sns.heatmap(rf_cm, annot=True, fmt="d", cmap="Blues", xticklabels=original_labels, yticklabels=original_labels)
plt.title("RandomForest Confusion Matrix")
plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.show()


# In[28]:


# Get feature importances from the model
feature_importances = rf_model.feature_importances_

# Create a DataFrame for easy plotting
features = pd.DataFrame({
    'Feature': X_train.columns,
    'Importance': feature_importances
})

# Sort the features by importance
features = features.sort_values(by='Importance', ascending=False)

# Plot the feature importance
plt.figure(figsize=(12, 8))
sns.barplot(x='Importance', y='Feature', data=features)
plt.title('Feature Importances in RandomForest Classifier')
plt.xlabel('Importance')
plt.ylabel('Features')
plt.show()


# In[29]:


### XGBoost Classifier
# Initialize and train the XGBoost model
xgb_model = XGBClassifier(use_label_encoder=False, eval_metric='mlogloss', random_state=42)
xgb_model.fit(X_train, y_train)


# In[30]:


# Make predictions
xgb_predictions = xgb_model.predict(X_test)

# Evaluate the model
xgb_accuracy = accuracy_score(y_test, xgb_predictions)
xgb_precision = precision_score(y_test, xgb_predictions, average='weighted')
xgb_recall = recall_score(y_test, xgb_predictions, average='weighted')
xgb_f1 = f1_score(y_test, xgb_predictions, average='weighted')

print("XGBoost Classifier Metrics:")
print(f"Accuracy: {xgb_accuracy}")
print(f"Precision: {xgb_precision}")
print(f"Recall: {xgb_recall}")
print(f"F1 Score: {xgb_f1}")
print("\nClassification Report:\n", classification_report(y_test, xgb_predictions))


# In[31]:


# Confusion Matrix for XGBoost
xgb_cm = confusion_matrix(y_test, xgb_predictions)

# Map the unique encoded labels back to the original labels
unique_labels = np.unique(y_test)
original_labels = label_encoder.inverse_transform(unique_labels)  # Inverse transform

# Plotting the Confusion Matrix with original labels
plt.figure(figsize=(8, 6))
sns.heatmap(xgb_cm, annot=True, fmt="d", cmap="Greens", xticklabels=original_labels, yticklabels=original_labels)
plt.title("XGBoost Confusion Matrix")
plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.show()


# In[32]:


import pickle

# Save the LabelEncoder
with open('label_encoder.pkl', 'wb') as f:
    pickle.dump(label_encoder, f)

# Save the XGBoost model
with open('xgb_model.pkl', 'wb') as f:
    pickle.dump(xgb_model, f)


# In[ ]: