# =====================================================
# SCAM DETECTION AND WARNING SYSTEM

# =====================================================

# STEP 1: IMPORT LIBRARIES

import tkinter as tk
from tkinter import ttk, messagebox
from tkinter.scrolledtext import ScrolledText
import sqlite3
import re
from urllib.parse import urlparse
from datetime import datetime
from PIL import Image, ImageTk

# STEP 2: COLOR THEME

BG = "#071426"
PANEL = "#10243D"
INPUT_BG = "#0B1B30"

BLUE = "#168BFF"
LIGHT_BLUE = "#48B5FF"
RED = "#F04452"
ORANGE = "#FF9F43"
GREEN = "#20C997"

WHITE = "#F4F8FF"
MUTED = "#A8B8CC"

# STEP 3: DATABASE CONNECTION
import os
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "scam_detection.db")
conn = sqlite3.connect(DB_PATH)
print("DATABASE PATH:", DB_PATH)
conn.cursor()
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

# STEP 4: DETECTION KEYWORDS

scam_keywords = [
    "you have won",
    "you won",
    "you are a winner",
    "claim your prize",
    "claim your reward",
    "lottery winner",
    "free cash",
    "cash prize",
    "cash reward",
    "lucky winner",
    "congratulations winner",
    "selected for a prize",
    "send otp",
    "share otp",
    "verify your otp",
    "share your pin",
    "send your password",
    "bank details",
    "account blocked",
    "account suspended",
    "processing fee",
    "registration fee",
    "pay first",
    "send money to claim",
    "verify your bank account",
    "claim your cash",
    "receive your reward",
    "you have been selected",
    "urgent payment",
    "investment guaranteed",
    "double your money"
]

# STEP : GENERIC LINK CHECK - KISI BHI LINK KE LIYE

def check_any_link(url):
    points = 0
    link_reasons = []

    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    full_url = url.lower()

    if not url.startswith("https://"):
        points += 2
        link_reasons.append("Link secure nahi hai (https nahi hai)")

    if "@" in url:
        points += 3
        link_reasons.append("Link me @ hai, ye nakli login page ho sakta hai")

    if len(url) > 75:
        points += 2
        link_reasons.append("Link bahut lamba aur ajeeb hai")

    if domain.count("-") >= 2:
        points += 2
        link_reasons.append("Domain me - zyada hain, nakli lag raha hai")

    if re.search(r"\d+\.\d+\.\d+\.\d+", url):
        points += 3
        link_reasons.append("Link me IP address hai, asli website nahi hai")

    if domain.endswith(".xyz") or domain.endswith(".top") or domain.endswith(".click"):
        points += 2
        link_reasons.append("Ajeeb domain hai (.xyz / .top)")

    return points, link_reasons
# STEP 5: SCAM DETECTION FUNCTION

def detect_scam(message):

    text = message.lower()

    score = 0
    reasons = []

    def add_score(points, reason):
        nonlocal score

        score += points

        if reason not in reasons:
            reasons.append(reason)

    # 1. Suspicious keywords

    for keyword in scam_keywords:

        if keyword in text:
            add_score(
                3,
                "Suspicious keyword: " + keyword
            )

    # 2. Fake money and prize detection

    money_pattern = (
        r'(?:rs\.?|pkr|rupees?|usd|\$)\s*[\d,]+'
        r'|\b[\d,]+\s*(?:rupees?|pkr|rs\.?)'
    )

    has_amount = bool(
        re.search(money_pattern, text)
        or re.search(r'\b\d{4,}\b', text)
    )

    prize_words = [
        "won", "win", "winner", "winning",
        "prize", "reward", "lottery",
        "claim", "cash", "selected",
        "congratulations"
    ]

    if has_amount and any(word in text for word in prize_words):

        add_score(
            4,
            "Suspicious money or prize offer detected"
        )

    # 3. OTP and password requests

    if re.search(
        r'\b(otp|one[- ]time password|pin|password)\b',
        text
    ):

        if re.search(
            r'\b(send|share|tell|provide|give|enter|submit)\b',
            text
        ):

            add_score(
                4,
                "Request for confidential security information"
            )

# 4. Suspicious link detection

    urls = re.findall(
        r'(?:https?://|www\.)[^\s]+',
        text
    )

    short_domains = [
        "bit.ly", "tinyurl.com", "t.co",
        "cutt.ly", "is.gd", "rb.gy"
    ]

    for url in urls:



# Generic check - koi bhi link ho, check hoga
            link_points, link_reasons = check_any_link(url)
            for r in link_reasons:
                add_score(
                    link_points,
                    r
                )

            if any(domain in url for domain in short_domains):


                     add_score(
                                points=3,
                                reason="Shortened link detected"
                     )

            else:

                 add_score(
                      points=1,
                      reason="Message contains a web link; verify it before opening"
            )

#5 Link combined with suspicious instructions

    link_action_words = [
        "click", "verify", "claim",
        "login", "update", "password",
        "bank", "otp", "account"
    ]

    if urls and any(word in text for word in link_action_words):

        add_score(
               points=2,
               reason="Link combined with suspicious instructions"
        )

# 6. Suspicious phone call detection

    call_patterns = [
        r'\bcall\s+(?:this|the)\s+(?:number|phone)\b',
        r'\bcall\s+back\b',
        r'\bmissed call\b',
        r'\bcall now\b',
        r'\bcall to claim\b',
        r'\bcontact us to receive\b',
        r'\bcall immediately\b'
    ]

    for pattern in call_patterns:

        if re.search(pattern, text):

            add_score(
                2,
                "Suspicious phone call instruction"
            )
            break

    phone_pattern = r'(?<!\w)(?:\+?\d[\d\s-]{8,}\d)(?!\w)'

    if re.search(phone_pattern, message):

        if re.search(
            r'\b(call|contact|claim|prize|reward|winner)\b',
            text
        ):

            add_score(
                2,
                "Phone number linked with a suspicious offer"
            )

# 7. Urgent and pressure language

    urgency_words = [
        "urgent", "immediately", "act now",
        "hurry up", "last chance",
        "limited time", "today only",
        "within 24 hours"
    ]

    if any(word in text for word in urgency_words):

        add_score(
            1,
            "Urgent or pressure-based language"
        )

# 8. Payment requests

    payment_patterns = [
        r'\bpay\s+(?:a\s+)?(?:fee|tax|charge)\b',
        r'\bsend\s+(?:a\s+)?(?:fee|payment|money)\b',
        r'\btransfer\s+(?:the\s+)?money\b',
        r'\bpay\s+first\b'
    ]

    for pattern in payment_patterns:

        if re.search(pattern, text):

            add_score(
                3,
                "Suspicious payment request"
            )
            break

# 9. Final classification

    if score >= 5:

        result = "SCAM DETECTED"

    elif score >= 2:

        result = "SUSPICIOUS MESSAGE"

    else:

        result = "LIKELY SAFE"

    return result, reasons

# STEP 6: SAVE MESSAGE IN DATABASE

def save_history(message, result, reasons):
    print("SAVED HO GAYA:", message)
    current_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    reason_text = "; ".join(reasons)

    cursor.execute(
        """
        INSERT INTO history
        (message, result, reasons, date_time)
        VALUES (?, ?, ?, ?)
        """,
        (
            message,
            result,
            reason_text,
            current_time
        )
    )

    conn.commit()

# STEP 7: SHOW ALERT

def show_alert(result):

    if result == "SCAM DETECTED":

        root.bell()

        messagebox.showerror(
            "SCAM ALERT!",
            "SCAM DETECTED!\n\n"
            "This message contains strong scam indicators.\n"
            "Do not click suspicious links or share OTPs."
        )

    elif result == "SUSPICIOUS MESSAGE":

        root.bell()

        messagebox.showwarning(
            "SECURITY WARNING!",
            "SUSPICIOUS MESSAGE!\n\n"
            "Verify the sender before responding."
        )

# STEP 8: CHECK MESSAGE

def check_message():

    message = message_box.get(
        "1.0",
        tk.END
    ).strip()

    if not message:

        messagebox.showwarning(
            "Warning",
            "Please write or paste a message first!"
        )

        return

    result, reasons = detect_scam(message)

    # Display main result

    result_label.config(text=result)

    if result == "SCAM DETECTED":

        result_label.config(fg=RED)
        result_icon.config(text="⚠", fg=RED)

    elif result == "SUSPICIOUS MESSAGE":

        result_label.config(fg=ORANGE)
        result_icon.config(text="!", fg=ORANGE)

    else:

        result_label.config(fg=GREEN)
        result_icon.config(text="✓", fg=GREEN)

    # Display reasons

    if reasons:

        reason_text = "\n".join(
            "• " + reason for reason in reasons
        )

    else:

        reason_text = (
            "No strong suspicious patterns detected.\n"
            "Always verify unknown senders."
        )

    details_label.config(text=reason_text)

    # Highlight active status

    highlight_status(result)

    # Save every checked message

    save_history(message, result, reasons)

    # Show warning if needed

    show_alert(result)

# STEP 9: STATUS INDICATORS

def highlight_status(result):

    scam_status.config(
        bg=PANEL,
        fg=RED
    )

    suspicious_status.config(
        bg=PANEL,
        fg=ORANGE
    )

    safe_status.config(
        bg=PANEL,
        fg=GREEN
    )

    if result == "SCAM DETECTED":

        scam_status.config(
            bg=RED,
            fg=WHITE
        )

    elif result == "SUSPICIOUS MESSAGE":

        suspicious_status.config(
            bg=ORANGE,
            fg=BG
        )

    elif result == "LIKELY SAFE":

        safe_status.config(
            bg=GREEN,
            fg=BG
        )

# STEP 10: PASTE MESSAGE

def paste_message():

    try:

        copied_text = root.clipboard_get()

        message_box.delete(
            "1.0",
            tk.END
        )

        message_box.insert(
            tk.END,
            copied_text
        )

    except tk.TclError:

        messagebox.showwarning(
            "Warning",
            "Clipboard is empty!"
        )

# STEP 11: CLEAR MESSAGE

def clear_message():

    message_box.delete(
        "1.0",
        tk.END
    )

    result_label.config(
        text="Waiting for message...",
        fg=MUTED
    )

    result_icon.config(
        text="●",
        fg=BLUE
    )

    details_label.config(text="")

    # Reset all status indicators

    highlight_status("WAITING")

# STEP 12: VIEW MESSAGE HISTORY

def show_history():

    history_window = tk.Toplevel(root)
    history_window.lift()
    history_window.focus_force()

    history_window.title("Message History")

    history_window.geometry("850x550")

    history_window.configure(bg=BG)

    heading = tk.Label(
        history_window,
        text="PREVIOUS MESSAGE HISTORY",
        font=("Arial", 18, "bold"),
        bg=BG,
        fg=LIGHT_BLUE
    )

    heading.pack(pady=15)

    history_area = ScrolledText(
        history_window,
        font=("Consolas", 10),
        bg=INPUT_BG,
        fg=WHITE,
        insertbackground=WHITE,
        wrap=tk.WORD,
        padx=12,
        pady=12
    )

    history_area.pack(
        fill="both",
        expand=True,
        padx=15,
        pady=10
    )

    cursor.execute("""
        SELECT message, result, reasons, date_time
        FROM history
        ORDER BY id DESC
    """)

    records = cursor.fetchall()
    print("HISTORY ME MILA:", records)

    if records:

        for record in records:

            history_area.insert(
                tk.END,
                "MESSAGE: " + record[0] + "\n"
            )

            history_area.insert(
                tk.END,
                "RESULT: " + record[1] + "\n"
            )

            history_area.insert(
                tk.END,
                "REASONS: " + (record[2] or "None") + "\n"
            )

            history_area.insert(
                tk.END,
                "DATE: " + record[3] + "\n"
            )

            history_area.insert(
                tk.END,
                "-" * 75 + "\n\n"
            )

    else:

        history_area.insert(
            tk.END,
            "No previous records found."
        )

    history_area.config(state=tk.DISABLED)

    # Clear history button

    def clear_history():

        answer = messagebox.askyesno(
            "Clear History",
            "Are you sure you want to delete all history?",
            parent=history_window
        )

        if answer:

            cursor.execute("DELETE FROM history")

            conn.commit()

            history_area.config(state=tk.NORMAL)

            history_area.delete(
                "1.0",
                tk.END
            )

            history_area.insert(
                tk.END,
                "No previous records found."
            )

            history_area.config(state=tk.DISABLED)

            messagebox.showinfo(
                "Success",
                "History cleared successfully!",
                parent=history_window
            )

    clear_button = ttk.Button(
        history_window,
        text="Clear History",
        command=clear_history,
        style="Red.TButton"
    )

    clear_button.pack(pady=10)

# STEP 13: MAIN WINDOW

root = tk.Tk()

root.title("Scam Detection and Warning System")

root.geometry("600x700")

root.minsize(750, 700)

root.configure(bg=BG)

# STEP 14: BUTTON STYLES

style = ttk.Style()

style.theme_use("clam")

style.configure(
    "Blue.TButton",
    font=("Arial", 10, "bold"),
    background=BLUE,
    foreground=WHITE,
    padding=10
)

style.configure(
    "Red.TButton",
    font=("Arial", 10, "bold"),
    background=RED,
    foreground=WHITE,
    padding=10
)

style.configure(
    "Outline.TButton",
    font=("Arial", 10, "bold"),
    background=PANEL,
    foreground=LIGHT_BLUE,
    padding=10
)

# STEP 15: HEADER

header = tk.Frame(
    root,
    bg="#0B2340",
    height=50
)

header.pack(fill="x")

header.pack_propagate(False)


#logo

import os

import sys
def resource_path(relative_path):
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

logo_path = resource_path("logo.png")
logo_img = Image.open(logo_path)
logo_img = logo_img.resize((50, 50))
logo_photo = ImageTk.PhotoImage(logo_img)

logo_label = tk.Label(header, image=logo_photo, bg="#0B2340")
logo_label.pack(side="left", padx=15, pady=5)

# STEP 17: INSTRUCTIONS
main_frame = tk.Frame(root, bg=PANEL)
main_frame.pack(fill="x", padx=12, pady=12)

instruction_label = tk.Label(
     main_frame,
     text="CHECK YOUR MESSAGE",
     font=("Arial", 14, "bold"),
     bg=BG,
     fg=LIGHT_BLUE
)

instruction_label.pack(anchor="w")

description = tk.Label(
    main_frame,
    text="Write or paste a received message to detect suspicious activity.",
    font=("Arial", 10),
    bg=BG,
    fg=MUTED
)

description.pack(anchor="w", pady=5)

# STEP 18: MESSAGE INPUT

input_frame = tk.Frame(
    main_frame,
    bg=PANEL,
    padx=12,
    pady=12
)

input_frame.pack(fill="x", pady=8)

message_box = ScrolledText(
    input_frame,
    height=2,
    font=("Arial", 12),
    wrap=tk.WORD,
    bg=INPUT_BG,
    fg=WHITE,
    insertbackground=WHITE,
    relief="flat",
    padx=12,
    pady=12
)

message_box.pack(fill="both", expand=True)

# STEP 19: BUTTONS

button_frame = tk.Frame(
    main_frame,
    bg=BG
)

button_frame.pack(pady=10)

paste_button = ttk.Button(
    button_frame,
    text="Paste Message",
    command=paste_message,
    style="Outline.TButton"
)

paste_button.grid(row=0, column=0, padx=5)

check_button = ttk.Button(
    button_frame,
    text="Check Message",
    command=check_message,
    style="Blue.TButton"
)

check_button.grid(row=0, column=1, padx=5)

clear_button = ttk.Button(
    button_frame,
    text="Clear",
    command=clear_message,
    style="Red.TButton"
)

clear_button.grid(row=0, column=2, padx=5)

# STEP 20: HISTORY BUTTON

history_button = ttk.Button(
    main_frame,
    text="View Message History",
    command=show_history,
    style="Outline.TButton"
)


history_button.pack(pady=5)

# STEP 21: RESULT PANEL

result_frame = tk.Frame(
    main_frame,
    bg=PANEL,
    padx=15,
    pady=12
)

result_frame.pack(fill="x", pady=8)

result_heading = tk.Label(
    result_frame,
    text="DETECTION RESULT",
    font=("Arial", 12, "bold"),
    bg=PANEL,
    fg=LIGHT_BLUE
)

result_heading.pack(anchor="w")

result_icon = tk.Label(
    result_frame,
    text="●",
    font=("Arial", 20, "bold"),
    bg=PANEL,
    fg=BLUE
)

result_icon.pack(anchor="w")

result_label = tk.Label(
    result_frame,
    text="Waiting for message...",
    font=("Arial", 17, "bold"),
    bg=PANEL,
    fg=MUTED
)

result_label.pack(anchor="w", pady=4)

details_label = tk.Label(
    result_frame,
    text="",
    font=("Arial", 10),
    bg=PANEL,
    fg=WHITE,
    justify="left",
    wraplength=780
)

details_label.pack(anchor="w", pady=5)

# STEP 22: PERMANENT STATUS INDICATORS

status_title = tk.Label(
    main_frame,
    text="DETECTION STATUS LEVELS",
    font=("Arial", 11, "bold"),
    bg=BG,
    fg=LIGHT_BLUE
)

status_title.pack(pady=(8, 5))

status_frame = tk.Frame(
    main_frame,
    bg=BG
)

status_frame.pack(fill="x")

scam_status = tk.Label(
    status_frame,
    text="● SCAM DETECTED",
    font=("Arial", 9, "bold"),
    bg=PANEL,
    fg=RED,
    padx=8,
    pady=10
)

scam_status.pack(
    side="left",
    expand=True,
    fill="x",
    padx=3
)

suspicious_status = tk.Label(
    status_frame,
    text="● SUSPICIOUS",
    font=("Arial", 9, "bold"),
    bg=PANEL,
    fg=ORANGE,
    padx=8,
    pady=10
)

suspicious_status.pack(
    side="left",
    expand=True,
    fill="x",
    padx=3
)

safe_status = tk.Label(
    status_frame,
    text="● LIKELY SAFE",
    font=("Arial", 9, "bold"),
    bg=PANEL,
    fg=GREEN,
    padx=8,
    pady=10
)

safe_status.pack(
    side="left",
    expand=True,
    fill="x",
    padx=3
)

# STEP 23: FOOTER

footer = tk.Label(
    root,
    text="STAY ALERT  |  THINK BEFORE YOU CLICK  |  STAY SAFE",
    font=("Arial", 9, "bold"),
    bg="#0B2340",
    fg=LIGHT_BLUE,
    pady=10
)

footer.pack(fill="x")

# STEP 24: CLOSE DATABASE SAFELY

def close_application():

    conn.close()

    root.destroy()

root.protocol(
    "WM_DELETE_WINDOW",
    close_application
)

# STEP 25: RUN APPLICATION

root.mainloop()