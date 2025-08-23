# RiskAnalyzer the Quizz

This project is a **Python/Flask reimplementation** of the original [RiskAnalyzer](https://github.com/jgamblin/RiskAnalyzer) project by [jgamblin](https://github.com/jgamblin).  
The idea is the same: a simple quiz-style game to test your knowledge of software vulnerabilities.  
This version is fully written in **Python** with **Flask** and **SQLite**.

---

## 🚀 Features

- Quiz game with **two modes**:  
  - **CVSS** (guess the CVSS base score)  
  - **CWE** (guess the CWE ID)  
- **15 random questions** per game session.  
- **Scoring system**:  
  - ✅ Correct = +3 points  
  - 💡 Hint (eliminate 2 wrong answers) = –1 point  
- Session-based tracking using Flask sessions.  
- **Leaderboard** with three tabs:  
  - 🌍 Global (all scores)  
  - 📊 CVSS-only  
  - 🛡 CWE-only  
- Responsive **Bootstrap** design.  


![screenshot quizz](./.github/screenshot.png)

---

## 📂 Project Structure

```
riskanalyzer-game/
├── app.py              # Flask web application
├── refresh_db.py       # Script to refresh the CVE database from CSV
├── requirements.txt    # Python dependencies
├── updateCVE.py        # Script to update CVES.csv 
├── templates/          # HTML templates (Bootstrap)
│   ├── index.html
│   ├── start.html
│   ├── leaderboard.html
│   └── leaderboard_table.html
├── static/             # CSS, JS, images
│   └── style.css
└── cves.csv            # CVE dataset (must be provided manually)
```

---

## ⚙️ Installation

1. Clone or download this repository.  
2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Add `cves.csv` (you must generate this file first):

```bash
python updateCVE.py
```

```bash
Downloading |███████████████░░░░░░░░░░░░░|  62%  651.2/1048.0 MB @ 8.34 MB/s (~0.8 min left)
```


4. Import `cves.csv` into sqlite database 

```bash
python refresh_db.py
```

(Use `--init` 1st time or to reset the scores.)

---

## ▶️ Running the Game

```bash
python app.py
```

Then open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser.

---

## 🙏 Credits

- Original idea: [RiskAnalyzer by jgamblin](https://github.com/jgamblin/RiskAnalyzer)  
- Python/Flask version: Julien Mousqueton (2025)  

---

## 📜 License

This project is released under the **MIT License**, same as the original project.
