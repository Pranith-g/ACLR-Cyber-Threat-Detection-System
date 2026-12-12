# 🛡️ ACLR Cyber Threat Detection System

An AI-powered Cyber Threat Detection System built using Machine Learning, Deep Learning, TensorFlow, and Streamlit.

The application helps detect various cyber threats including malware, malicious URLs, suspicious IP addresses, and potentially dangerous files through an interactive web interface.

---

## Features

- Malware Detection
- URL Threat Detection
- IP Threat Detection
- File Threat Detection
- Manual Threat Analysis
- Automatic Threat Scan
- Interactive Streamlit Dashboard
- Machine Learning & Deep Learning Models

---

## Technologies Used

- Python
- Streamlit
- TensorFlow
- Scikit-learn
- Pandas
- NumPy
- Joblib
- Matplotlib
- Plotly

---

## Project Structure

```
ACLR-Cyber-Threat-Detection-System
│
├── assets/
├── dataset/
├── model/
├── models/
├── pages/
├── utils/
├── app.py
├── dashboard.py
├── train_exe_model.py
├── train_multiformat_file_model.py
├── validate_multiformat_detector.py
├── generate_large_sample_test_files.py
├── requirements.txt
└── README.md
```

---

## Installation

Clone the repository

```bash
git clone https://github.com/Pranith-g/ACLR-Cyber-Threat-Detection-System.git
```

Move into the project

```bash
cd ACLR-Cyber-Threat-Detection-System
```

Install dependencies

```bash
pip install -r requirements.txt
```

Run the application

```bash
streamlit run app.py
```

---

## Dataset

This project uses datasets for:

- Malware Detection
- URL Detection
- IP Threat Detection
- File Threat Detection

---

## Training and Validation

```bash
python train_exe_model.py                  # train the executable (PE) classifier
python train_multiformat_file_model.py     # train the multi-format file classifier
python generate_large_sample_test_files.py # write safe/suspicious samples to sample_test_files/
python validate_multiformat_detector.py    # run the file detector against built-in test cases
```

---

## Machine Learning Models

The project includes trained models using:

- Artificial Neural Network (ANN)
- Convolutional Neural Network (CNN)
- Long Short-Term Memory (LSTM)
- Recurrent Neural Network (RNN)
- Scikit-learn Models

---

## Future Improvements

- Real-time Network Monitoring
- Email Phishing Detection
- Ransomware Detection
- API Integration
- Threat Intelligence Integration

---

## Author

**Pranith G**

Computer Science Student

Interested in:

- Artificial Intelligence
- Machine Learning
- Cybersecurity

---

## License

This project is for educational purposes.
