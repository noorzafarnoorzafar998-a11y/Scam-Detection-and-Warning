# =====================================================
# SCAM DETECTION AND WARNING SYSTEM 
# =====================================================
import tkinter as tk
from tkinter import ttk, messagebox
from tkinter.scrolledtext import ScrolledText
import sqlite3
import re
import os
import sys
from urllib.parse import urlparse
from datetime import datetime
from PIL import Image, ImageTk

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB

# ---------- COLOR THEME ----------
BG = "#FFEAD8"
PANEL = "#FFF7EF"
INPUT_BG = "#FFFFFF"
CARD = "#FFFDFB"
MAROON = "#7F1D1D"
ORANGE_DARK = "#C2410C"
RED = "#B91C1C"
ORANGE = "#D97706"
GREEN = "#15803D"
TEAL = "#0F766E"
TEXT_DARK = "#4A1A1A"
MUTED = "#7A5A5A"
WHITE = "#FFFFFF"

# ---------- DATABASE ----------
if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DB_PATH = os.path.join(BASE_DIR, "scam_detection.db")
conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()
cursor.execute("""
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message TEXT,
    result TEXT,
    reasons TEXT,
    date_time TEXT
)
""")
conn.commit()

# ---------- KEYWORDS ----------
scam_keywords = [
    "you have won", "you won", "you are a winner", "claim your prize",
    "claim your reward", "lottery winner", "free cash", "cash prize",
    "cash reward", "lucky winner", "congratulations winner",
    "selected for a prize", "send otp", "share otp", "verify your otp",
    "share your pin", "send your password", "bank details",
    "account blocked", "account suspended", "processing fee",
    "registration fee", "pay first", "send money to claim",
    "verify your bank account", "claim your cash", "receive your reward",
    "you have been selected", "urgent payment",
    "investment guaranteed", "double your money",
    "jeet gaye", "mubarak ho", "inaam", "paisay bhejo", "paise bhejo",
    "lottery jeet", "otp bhejo", "otp share", "bank se bol raha","verify your identity", "confirm your identity", "unusual activity",
    "suspicious activity", "your account will be closed",
    "click the link below", "click here to verify", "update your information",
    "your parcel is waiting", "delivery failed", "customs fee",
    "you have a pending payment", "refund is pending", "claim your refund",
    "work from home", "earn money online", "guaranteed income",
    "limited offer", "act fast", "do not ignore", "final warning",
    "your subscription will expire", "payment failed", "re-activate your account",
    "dear customer", "dear user", "kindly verify", "security alert", 
]

# ----------  TRAINING DATA ----------
scam_messages = [
    # Prize / lottery scams
    "Congratulations you won 50000 rupees claim your prize now",
    "Mubarak ho apka 25 lakh ka inaam nikla hai processing fee bhejo",
    "Jeeto Pakistan league mein apka number select hua hai WhatsApp karein",
    "Apke number par 10 tola sona aur 5 lakh cash inaam nikla hai",
    "Lottery ticket number 8842 won grand prize contact agent",
    "Tax jama karwayein aur apna inaam hasil karein jaldi karein",
    "Apki qismat khul gayi hai lucky draw mein car nikli hai rabta karein",
    "You are selected as lucky winner of iphone claim now",
    "Bumper prize scheme mein apka mobile number winner hai",
    "Inaam ki raqam lene ke liye pehle 2000 fee jama karwayein",
    "Congratulations dear customer you won umrah ticket package",
    "Apka inaam bank mein jama hai account number bhejein",
    "Gold coin aur cash prize jeetne par mubarakbad agent se baat karein",
    "Prize claim karne ki last date aaj hai foran call karein",

    # Bank / OTP scams
    "Send your bank OTP immediately to verify your account",
    "Your ATM card is suspended share your pin code to reactivate",
    "Dear customer update your bank details otherwise account closed",
    "Main bank manager bol raha hoon apki biometric verification honi hai",
    "HBL bank helpline se call kar rahe hain apna card number batayein",
    "Account unauthorized login detected verify password immediately",
    "Apka bank account band ho raha hai CNIC number bhejein",
    "Meezan bank se bol raha hoon apka debit card expire ho gaya hai",
    "Verification ke liye apke mobile par aya code batayein",
    "Your account will be blocked within 24 hours update information",
    "State bank ki taraf se account verify karwana lazmi hai",
    "Apki salary account mein masla hai otp share karein",
    "Card activate karne ke liye pin code confirm karein",
    "Bank officer bol raha hoon transaction rokni hai code dein",

    # JazzCash / Easypaisa scams
    "Apka jazzcash easypaisa account block ho gaya hai is number par call karein",
    "Easypaisa account upgrade karne ke liye pin batayein",
    "Jazzcash mein apke 15000 aye hain receive karne ke liye code dein",
    "Apka mobile account suspend hai tasdeeq ke liye rabta karein",
    "Raast payment pending hai approve karne ke liye otp bhejein",
    "Galti se apke account mein paise chale gaye wapas bhejein",
    "Easypaisa agent bol raha hoon account kholna hai fee bhejo",
    "Apka wallet limit barhana hai verification code share karein",

    # Government scheme scams
    "Benazir income support program se apke 15000 manzoor ho gaye hain rabta karein",
    "Ehsaas program ki taraf se apko imdad mili hai code bhejein",
    "Click this link to get free government relief fund money",
    "Wazir e azam youth loan scheme mein apka naam aya hai fee dein",
    "BISP ki qist lene ke liye is number par message karein",
    "Sehat card activate karne ke liye CNIC aur code bhejein",
    "Apko sarkari wazifa mila hai bank details dein",
    "Free atta scheme ke liye registration fee jama karwayein",
    "NADRA se bol rahe hain apka CNIC block hai tasdeeq karein",
    "Apki family ko imdadi raqam manzoor hui hai agent se milein",

    # Job / investment scams
    "Ghar baithe rozana 5000 kamayein sirf 500 registration fee dein",
    "Double your investment in 24 hours 100% guaranteed profit",
    "You have received a job offer pay security deposit to confirm seat",
    "Online kaam karke mahina lakh kamayein training fee bhejein",
    "Crypto investment mein paisa double guaranteed munafa",
    "Part time job sirf mobile se roz 3000 kamayein join karein",
    "Forex trading mein invest karein profit pakka hai",
    "Apko data entry job mili hai security fee jama karwayein",
    "Investment plan mein 10000 lagayein 20000 wapas milega",
    "Bina mehnat ameer banein sirf registration karwayein",

    # Parcel / bill / SIM scams
    "Your parcel is on hold due to unpaid customs fee click link to pay",
    "Urgent notice your electricity meter will be disconnected pay bill immediately",
    "Apki SIM band hone wali hai foran tasdeeq karwayein",
    "Apka parcel post office mein ruka hai charges ada karein",
    "Gas connection katne wala hai foran bill pay karein link par",
    "PTA ki taraf se apka mobile block ho raha hai tax dein",
    "Courier company se bol rahe hain address confirm karein fee dein",
    "Apke naam par parcel aya hai customs duty bhejein",

    # WhatsApp / family emergency scams
    "Apka WhatsApp code ghalti se chala gaya hai please forward kar dein",
    "Main apke abbu ka dost bol raha hoon emergency hai paise transfer kardein",
    "Main apka beta bol raha hoon accident ho gaya hai paise bhejo",
    "Mera naya number hai purana band ho gaya hai paise chahiye",
    "Dost hospital mein hai foran 20000 transfer kar do",
    "Main police station se bol raha hoon apka beta pakra gaya hai",
    "Apke rishtedar ko hirasat mein liya hai zamanat ke paise bhejein",
    "WhatsApp verify karne ke liye code batayein warna band ho jayega",

    # Free offer / link scams
    "Free internet package 50GB hasil karne ke liye link par click karein",
    "Jazz ki taraf se muft balance ke liye link kholein",
    "Apko free mobile mila hai delivery charges bhejein",
    "Click here and get free recharge for all networks",
    "Muft umrah package ke liye form bharein link par click karein",
    "Apka number free gift ke liye select hua hai address bhejein" ,  
    # English scam phrases
    "Apka number free gift ke liye select hua hai address bhejein",
    "Dear customer your account shows unusual activity verify your identity now",
    "Security alert suspicious login detected confirm your password immediately",
    "Your parcel delivery failed pay customs fee to release your package",
    "You have a pending refund claim your refund by clicking the link below",
    "Final warning your subscription will expire today update payment details",
    "Work from home and earn money online guaranteed income no experience needed",
    "Your payment failed re-activate your account to avoid service suspension",
    "Kindly verify your bank details otherwise your card will be blocked",
    "You won a free smartphone just pay delivery charges to receive it",
    "Investment opportunity double your savings with guaranteed monthly returns",
    "Your tax refund is ready submit your bank information to receive payment",
    "Dear user your email storage is full verify your account to continue",
    "Congratulations you are our millionth visitor claim your reward now",
    "Your loan application is approved pay processing charges to get amount",
    "Act fast limited offer free gift card for first hundred customers",
    "Do not ignore this message your account will be closed in 24 hours",
    "Your delivery is on hold confirm your address and pay small fee",
    "Earn five hundred dollars daily from your phone join our program",
    "Your bank card has been locked call our helpline and share your pin",
    "You have received a payment please enter your otp to accept money"
]


safe_messages = [
    "Assalam o alaikum bhai kya haal hain aaj milte hain",
    "Please send me today lecture notes on whatsapp",
    "Your order has been dispatched and will arrive tomorrow",
    "Kal university kitne baje jana hai",
    "Meeting is scheduled at 3 PM in the office",
    "Thanks for your help yesterday Allah hafiz",
    "Ammi ne kaha hai aate hue doodh aur dahi lete aana",
    "Bhai mera mobile balance khatam ho gaya hai call back karna",
    "Project ki file email kar di hai check kar lena",
    "Aaj mausam bohat acha hai sham ko bahar chalein",
    "Happy birthday mere dost Allah tumhein khush rakhe",
    "Doctor ki appointment kal subah 11 baje ki hai",
    "Your bank statement for the month of December is ready",
    "Thank you for shopping with us your receipt is attached",
    "Class cancel ho gayi hai aaj teacher nahi aaye",
    "Main raste mein hoon 10 minute tak ghar pohanch jaunga",
    "Gas ka bill jama karwa diya hai raseed table par hai",
    "Subah nashta kar ke nikalna time par pohanch jayenge",
    "Kal cricket match dekhne chalna hai ya ghar par dekhein",
    "Apna khayal rakhna aur pohanch kar message kar dena",
    "Assignment ki last date Friday hai yaad rakhna",
    "Bazaar se sabzi aur phal lete ana list bhej di hai",
    "Tumhari tabiyat kaisi hai ab bukhar utra ya nahi",
    "Exam ki tayyari kaisi ja rahi hai notes chahiye to batao",
    "Aaj office mein bohat kaam tha thak gaya hoon",
    "Jumma mubarak Allah apki duaein qabool farmaye",
    "Bhai ki shadi ki date pakki ho gayi hai December mein",
    "Gaari ki service karwani hai kal workshop jana hai",
    "Bachay school se aa gaye hain khana kha liya hai",
    "Library se kitab issue karwa li hai do haftay ke liye",
    "Kal barish ka imkan hai chhatri lete jana",
    "Tum ne jo khana banaya tha bohat mazay ka tha",
    "Sir ne kaha hai presentation kal hogi tayyar rehna",
    "Mobile ki battery khatam honay wali hai charger lagaya hai",
    "Ghar ki safai ho gayi hai mehman sham ko ayenge",
    "Your flight is confirmed departure time is 9 AM",
    "Please review the attached report and share feedback",
    "Team lunch is planned for tomorrow at the cafeteria",
    "The library will remain closed on Sunday",
    "Your appointment has been rescheduled to next Monday",
    "Namaz ka waqt ho gaya hai masjid chalte hain",
    "Bhai ko salaam kehna aur kehna phone kar le",
    "Aaj bijli bohat ja rahi hai garmi bhi zyada hai",
    "Tumhari awaz nahi aa rahi signal kamzor hai",
    "Kal doston ke saath picnic ka program banaya hai",
    "Ammi ki dawa khatam ho gayi hai pharmacy se lani hai",
    "Result aa gaya hai sab pass ho gaye hain alhamdulillah",
    "Train late hai station par intezar kar raha hoon",
    "Apna homework mukammal kar ke sona",
    "Sham ko chai par milte hain purani jagah par",    "Sham ko chai par milte hain purani jagah par",
    "The lecture has been shifted to eleven in the morning tomorrow",
    "Please bring your assignment file and notebook to class",
    "Thank you for your help I will return your book on Monday",
    "The meeting room is booked for the project discussion today",
    "Our team won the cricket match yesterday it was a great game",
    "Please review the attached document and share your comments",
    "The library books must be returned before the end of this week",
    "Happy anniversary to both of you stay blessed always",
    "I am stuck in traffic and will reach home in twenty minutes",
    "The teacher explained the chapter very well in todays class"
]

train_messages = scam_messages + safe_messages
train_labels = [1] * len(scam_messages) + [0] * len(safe_messages)

vectorizer = TfidfVectorizer(ngram_range=(1, 2))
X_train = vectorizer.fit_transform(train_messages)
ai_model = MultinomialNB()
ai_model.fit(X_train, train_labels)

class LinkChecker:
    def check(self, url):
        points = 0
        reasons = []
        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        if not url.startswith("https://"):
            points += 2
            reasons.append("No secure Link (no https)")
        if "@" in url:
            points += 3
            reasons.append("Link contains @ symbol, likely fake")
        if len(url) > 100:
            points += 2
            reasons.append("Link is unusually long, suspicious pattern")
        if domain.count("-") >= 2:
            points += 2
            reasons.append("Domain contains multiple dashes (-), likely fake")
        if re.search(r"\d+\.\d+\.\d+\.\d+", url):
            points += 3
            reasons.append("Link uses an IP address instead of a real domain")
        if domain.endswith(".xyz") or domain.endswith(".top") or domain.endswith(".click"):
            points += 2
            reasons.append("Suspicious top-level domain (.xyz / .top / .click)")

        trusted_tlds = (".com", ".com.pk", ".pk", ".org", ".edu", ".gov", ".net", ".edu.pk")
        if domain and not domain.endswith(trusted_tlds):
            points += 2
            reasons.append("Uncommon domain extension")

        brand_names = ["hbl", "jazz", "easypaisa", "meezan", "ubl", "google", "facebook"]
        for brand in brand_names:
            asli_domain = (
                f"{brand}.com", f"www.{brand}.com",
                f"{brand}.com.pk", f"www.{brand}.com.pk",
                f"{brand}.pk", f"www.{brand}.pk"
            )
            if brand in domain and domain not in asli_domain:
                points += 3
                reasons.append(f"Fake {brand.upper()} domain detected")
                break

        return points, reasons

link_checker = LinkChecker()

def detect_scam(message):
    text = message.lower()
    score = 0
    reasons = []

    def add_score(p, r):
        nonlocal score
        score += p
        if r not in reasons:
            reasons.append(r)

    # 1. Keyword Check
    for keywords in scam_keywords:
        if keywords in text:
            add_score(3, "Suspicious keyword: " + keywords)

    # 2. Money & Prize Offer Check
    money_pattern = r'(?:rs\.?|pkr|rupees?|usd|\$)\s*[\d,]+|\b[\d,]+\s*(?:rupees?|pkr|rs\.?)'
    has_amount = bool(re.search(money_pattern, text) or re.search(r'\b\d{4,}\b', text))
    prize_words = ["won", "win", "winner", "winning", "prize", "reward", "lottery",
                   "claim", "cash", "selected", "congratulations", "inaam", "lakh"]
    if has_amount and any(w in text for w in prize_words):
        add_score(4, "Suspicious money or prize offer detected")

    # 3. Confidential Info Check
    if re.search(r'\b(otp|one[- ]time password|pin|password|code)\b', text):
        if re.search(r'\b(send|share|tell|provide|give|enter|submit|bhejo|bhejein|batayein|forward)\b', text):
            add_score(4, "Request for confidential security information")

    # 4. URL / Link Check
    urls = re.findall(r'(?:https?://|www\.)[^\s]+', text)
    short_domains = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rb.gy"]
    for url in urls:
        lp, lr = link_checker.check(url)
        for r in lr:
            add_score(lp, r)
        if any(d in url for d in short_domains):
            add_score(3, "Shortened link detected")
        else:
            add_score(1, "Message contains a web link; verify it before opening")

    if urls and any(w in text for w in ["click", "verify", "claim", "login", "update", "password", "bank", "otp", "account"]):
        add_score(2, "Link combined with suspicious instructions")

    # 5. Phone Call Patterns
    call_patterns = [r'\bcall\s+(?:this|the)\s+(?:number|phone)\b', r'\bcall\s+back\b',
                     r'\bmissed call\b', r'\bcall now\b', r'\bcall to claim\b',
                     r'\bcall immediately\b', r'\bcall karein\b', r'\bplease contact \b']
    for p in call_patterns:
        if re.search(p, text):
            add_score(2, "Suspicious phone call instruction")
            break

    phone_pattern = r'(?<!\w)(?:\+?\d[\d\s-]{8,}\d)(?!\w)'
    if re.search(phone_pattern, message):
        if re.search(r'\b(call|contact|claim|prize|reward|winner|inaam|rabta)\b', text):
            add_score(2, "Phone number linked with a suspicious offer")

    # 6. Urgency Language
    if any(w in text for w in ["urgent", "immediately", "act now", "hurry up", "last chance",
                               "limited time", "today only", "within 24 hours", "jaldi karein", "foran"]):
        add_score(1, "Urgent or pressure-based language")

    # 7. Payment Request
    payment_patterns = [r'\bpay\s+(?:a\s+)?(?:fee|tax|charge)\b',
                        r'\bsend\s+(?:a\s+)?(?:fee|payment|money)\b',
                        r'\btransfer\s+(?:the\s+)?money\b', r'\bpay\s+first\b',
                        r'\bpaise\s+(?:bhejo|transfer)\b']
    for p in payment_patterns:
        if re.search(p, text):
            add_score(3, "Suspicious payment request")
            break

    # 8. OFFLINE AI PREDICTION
    X_test = vectorizer.transform([text])
    scam_prob = ai_model.predict_proba(X_test)[0][1]
    if scam_prob >= 0.75:
        add_score(3, f"AI Detection: Strong scam pattern matched ({int(scam_prob * 100)}% confidence)")
    elif scam_prob >= 0.58:
        add_score(2, f"AI Detection: Suspicious tone detected ({int(scam_prob * 100)}% confidence)")

    # Final Decision
    if score >= 6:
        result = "SCAM DETECTED"
    elif score >= 2:
        result = "SUSPICIOUS MESSAGE"
    else:
        result = "LIKELY SAFE"

    risk = min(98, 5 + score * 9) if score > 0 else 5
    return result, reasons, risk

def save_history(message, result, reasons):
    t = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute(
        "INSERT INTO history (message,result,reasons,date_time) VALUES (?,?,?,?)",
        (message, result, "; ".join(reasons), t)
    )
    conn.commit()

def show_alert(result):
    if result == "SCAM DETECTED":
        root.bell()
        messagebox.showerror("SCAM ALERT!", "SCAM DETECTED!\n\nDo not click links or share OTPs.")
    elif result == "SUSPICIOUS MESSAGE":
        root.bell()
        messagebox.showwarning("SECURITY WARNING!", "SUSPICIOUS MESSAGE!\n\nVerify sender before responding.")

# ---------- MAIN WINDOW ----------
root = tk.Tk()
root.title("Scam Detection and Warning System ")
root.geometry("780x860")
root.minsize(750, 800)
root.configure(bg=BG)

style = ttk.Style()
style.theme_use("alt")
style.configure("Maroon.TButton", font=("Times New Roman", 11, "bold"),
                background=MAROON, foreground="white", padding=10, borderwidth=0)
style.configure("Outline.TButton", font=("Times New Roman", 10, "bold"),
                background="white", foreground=MAROON, padding=9, borderwidth=1)
style.configure("History.TButton", font=("Times New Roman", 10, "bold"),
                background="#FFF1E6", foreground=MAROON, padding=8, borderwidth=1)

# HEADER
header = tk.Frame(root, bg="#FFE2C5", height=70)
header.pack(fill="x")
header.pack_propagate(False)

def resource_path(p):
    try:
        base = sys._MEIPASS
    except Exception:
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, p)

try:
    raw_logo = Image.open(resource_path("Scam logo.png"))
    window_icon = ImageTk.PhotoImage(raw_logo.resize((32, 32)))
    root.iconphoto(False, window_icon)
except Exception:
    pass

tk.Label(header, text="  Scam Detection and Warning System ",
         font=("Times New Roman", 15, "bold"), bg="#FFE2C5", fg=MAROON,
         justify="left").pack(side="left", pady=15)

# MAIN FRAME
main_frame = tk.Frame(root, bg=BG)
main_frame.pack(fill="both", expand=True, padx=14, pady=10)

tk.Label(main_frame, text=" CHECK YOUR MESSAGE", font=("Times New Roman", 15, "bold"),
         bg=BG, fg=MAROON, anchor="w").pack(fill="x")
tk.Label(main_frame, text="Write or paste a received message to detect suspicious activity.",
         font=("Times New Roman", 10), bg=BG, fg=MUTED, anchor="w").pack(fill="x", pady=(2, 10))

# INPUT BOX
input_frame = tk.Frame(main_frame, bg="white", highlightthickness=1, highlightbackground="#FDBA74")
input_frame.pack(fill="x", pady=5)
message_box = ScrolledText(input_frame, height=4, font=("Times New Roman", 12),
                           wrap=tk.WORD, bg="white", fg=TEXT_DARK, relief="flat", padx=12, pady=10)
message_box.pack(fill="both", expand=True)

# BUTTONS
btn_frame = tk.Frame(main_frame, bg=BG)
btn_frame.pack(pady=12)
ttk.Button(btn_frame, text="📋 Paste Message",
           command=lambda: (message_box.delete("1.0", tk.END),
                            message_box.insert(tk.END, root.clipboard_get())),
           style="Outline.TButton").grid(row=0, column=0, padx=6)
check_btn = ttk.Button(btn_frame, text="🛡 Check Message",
                       command=lambda: check_message(), style="Maroon.TButton")
check_btn.grid(row=0, column=1, padx=6)
ttk.Button(btn_frame, text="🗑 Clear",
           command=lambda: clear_message(), style="Outline.TButton").grid(row=0, column=2, padx=6)
ttk.Button(main_frame, text="🕒 View Message History",
           command=lambda: show_history(), style="History.TButton").pack(pady=5)

# RESULT
tk.Label(main_frame, text="🛡 DETECTION RESULT", font=("Times New Roman", 13, "bold"),
         bg=BG, fg=MAROON, anchor="w").pack(fill="x", pady=(10, 5))
result_frame = tk.Frame(main_frame, bg=CARD, highlightthickness=1, highlightbackground="#FDE68A")
result_frame.pack(fill="x", pady=2)
result_icon = tk.Label(result_frame, text="●", font=("Arial", 16, "bold"), bg=CARD, fg=TEAL)
result_icon.pack(side="left", padx=12)
result_label = tk.Label(result_frame, text="Waiting for message...",
                        font=("Times New Roman", 17, "bold"), bg=CARD, fg=TEXT_DARK)
result_label.pack(side="left", pady=14)
risk_label = tk.Label(result_frame, text="", font=("Times New Roman", 10, "bold"), bg=CARD, fg=GREEN)
risk_label.pack(side="right", padx=12)
details_label = tk.Label(main_frame, text="", font=("Times New Roman", 10), bg=BG,
                         fg=TEXT_DARK, justify="left", wraplength=720)
details_label.pack(anchor="w", pady=5)

# STATUS LEVELS
tk.Label(main_frame, text="DETECTION STATUS LEVELS", font=("Times New Roman", 10, "bold"),
         bg=BG, fg=MAROON).pack(pady=(10, 5))
status_frame = tk.Frame(main_frame, bg=BG)
status_frame.pack(fill="x")
scam_status = tk.Label(status_frame, text="● SCAM DETECTED ⚠", font=("Times New Roman", 9, "bold"),
                       bg="#E48F8F", fg=RED, padx=8, pady=10)
scam_status.pack(side="left", expand=True, fill="x", padx=3)
suspicious_status = tk.Label(status_frame, text="● SUSPICIOUS !", font=("Times New Roman", 9, "bold"),
                             bg="#E2CC83", fg="#683003", padx=8, pady=10)
suspicious_status.pack(side="left", expand=True, fill="x", padx=3)
safe_status = tk.Label(status_frame, text="● LIKELY SAFE 🛡", font=("Times New Roman", 9, "bold"),
                       bg="#9AF1B9", fg=GREEN, padx=8, pady=10)
safe_status.pack(side="left", expand=True, fill="x", padx=3)

# FOOTER
tk.Label(root, text="STAY ALERT  |  THINK BEFORE YOU CLICK  |  STAY SAFE",
         font=("Times New Roman", 9, "bold"), bg=MAROON, fg="white", pady=10).pack(fill="x", side="bottom")

def highlight_status(result):
    scam_status.config(bg="#E78383", fg=RED)
    suspicious_status.config(bg="#FAE793", fg="#BFC20C")
    safe_status.config(bg="#6FD894", fg=GREEN)
    if result == "SCAM DETECTED":
        scam_status.config(bg=RED, fg="white")
    elif result == "SUSPICIOUS MESSAGE":
        suspicious_status.config(bg=ORANGE, fg="white")
    elif result == "LIKELY SAFE":
        safe_status.config(bg=GREEN, fg="white")

def check_message():
    msg = message_box.get("1.0", tk.END).strip()
    if not msg:
        messagebox.showwarning("Warning", "Please write or paste a message first!")
        return

    result, reasons, risk = detect_scam(msg)
    result_label.config(text=result)

    if result == "LIKELY SAFE":
        risk_label.config(text=f"Safe: {100 - risk}%", fg=GREEN)
        result_icon.config(fg=GREEN)
    elif result == "SUSPICIOUS MESSAGE":
        risk_label.config(text=f"Scam Risk: {risk}%", fg=ORANGE)
        result_icon.config(fg=ORANGE)
    else:
        risk_label.config(text=f"Scam: {risk}%", fg=RED)
        result_icon.config(fg=RED)

    details_label.config(
        text="\n".join("• " + r for r in reasons) if reasons
        else "No strong suspicious patterns detected."
    )
    highlight_status(result)
    save_history(msg, result, reasons)
    show_alert(result)

def clear_message():
    message_box.delete("1.0", tk.END)
    result_label.config(text="Waiting for message...", fg=TEXT_DARK)
    result_icon.config(text="●", fg=TEAL)
    details_label.config(text="")
    risk_label.config(text="", fg=GREEN)
    highlight_status("WAITING")

def show_history():
    win = tk.Toplevel(root)
    win.title("Message History")
    win.geometry("850x550")
    win.configure(bg=BG)

    tk.Label(win, text="PREVIOUS MESSAGE HISTORY", font=("Times New Roman", 16, "bold"),
             bg=BG, fg=MAROON).pack(pady=15)
    area = ScrolledText(win, font=("Consolas", 10), bg="white", fg=TEXT_DARK,
                        wrap=tk.WORD, padx=12, pady=12)
    area.pack(fill="both", expand=True, padx=15, pady=10)

    cursor.execute("SELECT message,result,reasons,date_time FROM history ORDER BY id DESC")
    recs = cursor.fetchall()
    if recs:
        for r in recs:
            area.insert(tk.END, f"MESSAGE: {r[0]}\nRESULT: {r[1]}\nREASONS: {r[2]}\nDATE: {r[3]}\n" + "-" * 75 + "\n\n")
    else:
        area.insert(tk.END, "No previous records found.")
    area.config(state=tk.DISABLED)

    def clear_h():
        if messagebox.askyesno("Clear History", "Delete all history?", parent=win):
            cursor.execute("DELETE FROM history")
            conn.commit()
            area.config(state=tk.NORMAL)
            area.delete("1.0", tk.END)
            area.insert(tk.END, "No previous records found.")
            area.config(state=tk.DISABLED)

    ttk.Button(win, text="Clear History", command=clear_h, style="Maroon.TButton").pack(pady=10)

def close_app():
    conn.close()
    root.destroy()

root.protocol("WM_DELETE_WINDOW", close_app)
root.mainloop()