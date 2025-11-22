# main.py - የተሟላ የUSDT P2P ማስታወቂያ ሰሌዳ ኮድ

from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
import hashlib # ለይለፍ ቃል hash
import secrets # ለሴሽን (Session) ደህንነት
import os
import datetime

# --- መነሻ ማዋቀር ---
app = Flask(__name__)
# የይለፍ ቃል እና የቴሌብር ቁጥር እንዳይታይ ደህንነቱ የተጠበቀ ቁልፍ እንጠቀማለን
# ይህን ቁልፍ ወደ እውነተኛ ፕሮዳክሽን ሲያመጡ መለወጥዎን ያስታውሱ
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(16))
DB_NAME = 'p2p_market.db'
ADMIN_USER_IDS = {1} # ID ቁጥር 1 ያለው ተጠቃሚ አስተዳዳሪ ነው

# ለክፍያ ሂደት የሚያስፈልጉ ምናባዊ መረጃዎች
FEE_AMOUNT_USDT = 0.5 # የማስታወቂያ ክፍያ: 0.5 USDT

# --- የዳታቤዝ አወቃቀር ---
def get_db_connection():
    # በPydroid 3 ላይ የ SQLite ግንኙነት ይፈጥራል
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row # ለጥሩ ውጤት አሰጣጥ
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # 1. የተጠቃሚ ሠንጠረዥ (User Table)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            telegram_username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE,
            password_hash TEXT NOT NULL,
            date_joined DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # 2. የማስታወቂያ ሠንጠረዥ (Ad Listing Table)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS ads (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            ad_type TEXT NOT NULL, -- 'BUY' or 'SELL'
            usdt_amount REAL NOT NULL,
            price_birr REAL NOT NULL,
            payment_methods TEXT NOT NULL, -- 'CBE, Telebirr, etc.'
            contact_note TEXT,
            status TEXT NOT NULL, -- 'PENDING', 'ACTIVE', 'EXPIRED', 'CLOSED'
            fee_paid BOOLEAN DEFAULT 0,
            invoice_id TEXT UNIQUE, -- @Wallet ክፍያ መለያ
            date_posted DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    
    conn.commit()
    conn.close()

# --- የይለፍ ቃል ደህንነት ተግባራት ---
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def check_password(hashed_password, user_password):
    return hashed_password == hash_password(user_password)

def is_admin():
    return 'user_id' in session and session['user_id'] in ADMIN_USER_IDS

# --- የማስተናገጃ መንገዶች (Routes) ---

# የዋና ገጽ (ክፍል 2)
@app.route('/')
def index():
    success_message = request.args.get('success_message')
    error_message = request.args.get('error_message')
    return render_template('index.html', 
                           success_message=success_message, 
                           error_message=error_message)

# የምዝገባ ገጽ (ክፍል 1)
@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        # [የምዝገባ አመክንዮ] (ክፍል 1)
        username = request.form['username']
        telegram_username = request.form['telegram_username']
        email = request.form['email']
        password = request.form['password']
        password_confirm = request.form['password_confirm']
        
        if len(username) < 4 or len(password) < 6:
            return render_template('signup.html', error="ስም ቢያንስ 4፣ ይለፍ ቃል ቢያንስ 6 ፊደል ይሁን።")
        if password != password_confirm:
            return render_template('signup.html', error="የይለፍ ቃሎች አይመሳሰሉም።")
            
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            hashed_password = hash_password(password)
            
            cursor.execute('''
                INSERT INTO users (username, telegram_username, email, password_hash) 
                VALUES (?, ?, ?, ?)
            ''', (username, telegram_username, email, hashed_password))
            
            conn.commit()
            conn.close()
            
            return redirect(url_for('login', success_message="ምዝገባዎ ተሳክቷል! እባክዎ ይግቡ።"))
            
        except sqlite3.IntegrityError:
            return render_template('signup.html', error="የተጠቃሚ ስም ወይም ቴሌግራም ዩዘርኔም አስቀድሞ ተመዝግቧል።")
        except Exception as e:
            return render_template('signup.html', error=f"ስህተት ተፈጥሯል: {e}")
            
    return render_template('signup.html')

# የመግቢያ ገጽ (ክፍል 1)
@app.route('/login', methods=['GET', 'POST'])
def login():
    success_message = request.args.get('success_message')
    error_message = request.args.get('error_message')
    
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT id, password_hash, username FROM users WHERE username = ?", (username,))
        user_data = cursor.fetchone()
        conn.close()
        
        if user_data and check_password(user_data['password_hash'], password):
            session['user_id'] = user_data['id']
            session['username'] = user_data['username']
            # ወደ አስተዳዳሪ ገጽ መምራት
            if user_data['id'] in ADMIN_USER_IDS:
                return redirect(url_for('admin_dashboard'))
            return redirect(url_for('dashboard'))
        else:
            return render_template('login.html', error="ትክክለኛ ያልሆነ የተጠቃሚ ስም ወይም የይለፍ ቃል ነው።")
            
    return render_template('login.html', success_message=success_message, error_message=error_message)

# የመውጫ ገጽ
@app.route('/logout')
def logout():
    session.pop('user_id', None)
    session.pop('username', None)
    return redirect(url_for('index'))

# ማስታወቂያ መለጠፊያ ገጽ (ክፍል 3)
@app.route('/post_ad', methods=['GET', 'POST'])
def post_ad():
    if 'user_id' not in session:
        return redirect(url_for('login', next=request.url))

    payment_options = ["CBE", "Telebirr", "Awash Bank", "Abyssinia Bank", "Dashen Bank", "Other"]
    
    if request.method == 'POST':
        # [የማስታወቂያ መለጠፍ አመክንዮ] (ክፍል 3)
        user_id = session['user_id']
        ad_type = request.form['ad_type']
        usdt_amount = request.form['usdt_amount']
        price_birr = request.form['price_birr']
        payment_methods = request.form.getlist('payment_methods')
        contact_note = request.form['contact_note']

        try:
            usdt_amount = float(usdt_amount)
            price_birr = float(price_birr)
            if usdt_amount <= 0 or price_birr <= 0 or not payment_methods:
                raise ValueError
        except ValueError:
            return render_template('post_ad.html', error="ትክክለኛ መጠን፣ ዋጋ እና የክፍያ ዘዴዎችን ያስገቡ።", payment_options=payment_options)

        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            payment_methods_str = ", ".join(payment_methods)
            
            cursor.execute('''
                INSERT INTO ads (user_id, ad_type, usdt_amount, price_birr, payment_methods, contact_note, status, fee_paid) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (user_id, ad_type, usdt_amount, price_birr, payment_methods_str, contact_note, 'PENDING', 0))
            
            ad_id = cursor.lastrowid
            conn.commit()
            conn.close()
            
            return redirect(url_for('ad_payment', ad_id=ad_id))
            
        except Exception as e:
            return render_template('post_ad.html', error=f"ማስታወቂያ መለጠፍ አልተቻለም: {e}", payment_options=payment_options)
            
    return render_template('post_ad.html', payment_options=payment_options)

# የክፍያ ጥያቄ ገጽ (@Wallet API Simulation) (ክፍል 4)
@app.route('/ad_payment/<int:ad_id>')
def ad_payment(ad_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT user_id, status, invoice_id FROM ads WHERE id = ?", (ad_id,))
    ad_data = cursor.fetchone()

    if not ad_data or ad_data['user_id'] != session['user_id']:
        conn.close()
        return redirect(url_for('dashboard', error_message="ማስታወቂያው የርስዎ አይደለም ወይም የለም።"))
    
    if ad_data['status'] == 'ACTIVE':
        conn.close()
        return redirect(url_for('dashboard', success_message="ማስታወቂያዎ ንቁ ነው!"))

    invoice_id = ad_data['invoice_id'] if ad_data['invoice_id'] else secrets.token_hex(10)
    simulated_payment_link = f"https://t.me/wallet?start=pay_{invoice_id}" 
    
    if not ad_data['invoice_id']:
        cursor.execute("UPDATE ads SET invoice_id = ? WHERE id = ?", (invoice_id, ad_id))
        conn.commit()
    
    conn.close()

    return render_template('ad_payment.html', 
                           ad_id=ad_id, 
                           fee_amount=FEE_AMOUNT_USDT, 
                           payment_link=simulated_payment_link,
                           invoice_id=invoice_id)

# ለ@Wallet API Callback (ማረጋገጫ) የሚያገለግል መንገድ (ክፍል 4)
# በPydroid ላይ ለመሞከር ይህንን በብሮውዘርዎ መጥራት ያስፈልግዎታል
@app.route('/wallet-callback-test/<string:invoice_id>')
def handle_wallet_callback_test(invoice_id):
    # ይህ ተግባር የ@Walletን API Callback ምላሽ በመሞከር ይተካዋል
    # በእውነተኛው ሲስተም POST ጥያቄ ከ@Wallet API ነው የሚመጣው
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT status FROM ads WHERE invoice_id = ?", (invoice_id,))
    ad_status = cursor.fetchone()

    if not ad_status:
        conn.close()
        return f"Invoice ID {invoice_id} አልተገኘም!", 404

    if ad_status['status'] == 'ACTIVE':
        conn.close()
        return f"Invoice ID {invoice_id} አስቀድሞ ንቁ ነው!", 200

    cursor.execute("UPDATE ads SET status = 'ACTIVE', fee_paid = 1 WHERE invoice_id = ?", (invoice_id,))
    conn.commit()
    conn.close()
    
    return f"ክፍያ ተቀብሏል! ማስታወቂያ {invoice_id} ንቁ ሆኗል!", 200

# የገበያ ገጽ (ክፍል 5)
@app.route('/marketplace/<string:type>')
def marketplace(type):
    # [የገበያ አመክንዮ] (ክፍል 5)
    if type.upper() not in ['BUY', 'SELL']:
        return redirect(url_for('index', error_message="ትክክለኛ ያልሆነ የግብይት አይነት።"))

    selected_type = type.upper()
    conn = get_db_connection()
    cursor = conn.cursor()

    # ገበያውን በአደራደር ህግ መሰረት መደርደር
    if selected_type == 'BUY':
        order_by = 't1.price_birr DESC' # ሻጮች ከፍተኛውን ዋጋ እንዲያገኙ
        page_title = 'USDT ለመሸጥ የቀረቡ ማስታወቂያዎች'
    else: # type == 'SELL'
        order_by = 't1.price_birr ASC' # ገዢዎች ርካሹን ዋጋ እንዲያገኙ
        page_title = 'USDT ለመግዛት የቀረቡ ማስታወቂያዎች'

    query = f"""
        SELECT 
            t1.ad_type, t1.usdt_amount, t1.price_birr, t1.payment_methods, t1.id, t2.username 
        FROM ads t1
        JOIN users t2 ON t1.user_id = t2.id
        WHERE t1.status = 'ACTIVE' AND t1.fee_paid = 1 AND t1.ad_type = ?
        ORDER BY {order_by}
    """
    
    cursor.execute(query, (selected_type,))
    ads = cursor.fetchall()
    conn.close()
    
    return render_template('marketplace.html', ads=ads, selected_type=selected_type, page_title=page_title)

# የማስታወቂያ ዝርዝር ገጽ (ክፍል 5)
@app.route('/ad/<int:ad_id>')
def ad_detail(ad_id):
    # [የዝርዝር ገጽ አመክንዮ] (ክፍል 5)
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT 
            t1.ad_type, t1.usdt_amount, t1.price_birr, t1.payment_methods, t1.contact_note, 
            t2.username, t2.telegram_username
        FROM ads t1
        JOIN users t2 ON t1.user_id = t2.id
        WHERE t1.id = ? AND t1.status = 'ACTIVE' AND t1.fee_paid = 1
    ''', (ad_id,))
    
    ad_data = cursor.fetchone()
    conn.close()

    if not ad_data:
        return redirect(url_for('marketplace', type='SELL', error_message="ማስታወቂያው አይገኝም ወይም ንቁ አይደለም።"))
    
    # የAd Dataን በቀላሉ ለመጠቀም ወደ Dict እንቀይረው
    ad = dict(ad_data)
    ad['payment_methods'] = ad['payment_methods'].split(', ')
    
    return render_template('ad_detail.html', ad=ad)

# የተጠቃሚ ዳሽቦርድ (ክፍል 6)
@app.route('/dashboard')
def dashboard():
    # [የዳሽቦርድ አመክንዮ] (ክፍል 6)
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    user_id = session['user_id']
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT ad_type, usdt_amount, price_birr, status, id, date_posted, fee_paid, invoice_id FROM ads WHERE user_id = ? ORDER BY date_posted DESC", (user_id,))
    my_ads = cursor.fetchall()
    conn.close()
    
    ads_list = [dict(ad) for ad in my_ads] # ውጤቱን ወደ ዲክሽነሪ ዝርዝር እንቀይር
        
    return render_template('dashboard.html', ads=ads_list)

# ማስታወቂያን የመዝጋት ተግባር (ክፍል 6)
@app.route('/close_ad/<int:ad_id>')
def close_ad(ad_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    user_id = session['user_id']
    
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("UPDATE ads SET status = 'CLOSED' WHERE id = ? AND user_id = ?", (ad_id, user_id))
        conn.commit()
        conn.close()
        
        return redirect(url_for('dashboard', success_message="ማስታወቂያው ተዘግቷል።"))
        
    except Exception as e:
        return redirect(url_for('dashboard', error_message=f"ማስታወቂያውን መዝጋት አልተቻለም። ስህተት: {e}"))
        
# ማስታወቂያን ዳግም የማንቃት ተግባር (ክፍል 6)
@app.route('/renew_ad/<int:ad_id>')
def renew_ad(ad_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    # ክፍያውን ለመድገም ወደ ክፍያ ገጽ ይመራል
    return redirect(url_for('ad_payment', ad_id=ad_id))

# የአስተዳዳሪ መነሻ ገጽ (ክፍል 7)
@app.route('/admin')
def admin_dashboard():
    # [የአስተዳዳሪ ዳሽቦርድ አመክንዮ] (ክፍል 7)
    if not is_admin():
        return redirect(url_for('login', error_message="አስተዳዳሪ ብቻ ነው መግባት የሚችለው።"))

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(id) FROM users")
    total_users = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(id) FROM ads WHERE status = 'ACTIVE'")
    active_ads = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(id) FROM ads WHERE status = 'PENDING' AND fee_paid = 0")
    pending_fee_ads = cursor.fetchone()[0]
    
    # ክፍያ ያልተፈጸሙ ማስታወቂያዎችን ዝርዝር
    cursor.execute("""
        SELECT 
            t1.id, t2.username, t1.ad_type, t1.usdt_amount, t1.price_birr, t1.invoice_id, t1.date_posted
        FROM ads t1
        JOIN users t2 ON t1.user_id = t2.id
        WHERE t1.status = 'PENDING' AND t1.fee_paid = 0
        ORDER BY t1.date_posted ASC
    """)
    pending_ads = cursor.fetchall()
    conn.close()

    success_message = request.args.get('success_message')
    error_message = request.args.get('error_message')

    return render_template('admin_dashboard.html', 
                           total_users=total_users, 
                           active_ads=active_ads, 
                           pending_fee_ads=pending_fee_ads,
                           pending_ads=[dict(ad) for ad in pending_ads],
                           success_message=success_message,
                           error_message=error_message)

# ማስታወቂያን በእጅ ወደ ACTIVE የመቀየር ተግባር (ክፍል 7)
@app.route('/admin/activate_ad/<int:ad_id>')
def admin_activate_ad(ad_id):
    if not is_admin():
        return redirect(url_for('login'))

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("UPDATE ads SET status = 'ACTIVE', fee_paid = 1 WHERE id = ?", (ad_id,))
        conn.commit()
        conn.close()
        
        return redirect(url_for('admin_dashboard', success_message=f"ማስታወቂያ #{ad_id} በተሳካ ሁኔታ ንቁ ሆኗል።"))
        
    except Exception as e:
        return redirect(url_for('admin_dashboard', error_message=f"ማንቃት አልተቻለም። ስህተት: {e}"))

# ማስታወቂያን የመሰረዝ ተግባር (ክፍል 7)
@app.route('/admin/delete_ad/<int:ad_id>')
def admin_delete_ad(ad_id):
    if not is_admin():
        return redirect(url_for('login'))

    try:
        conn = get_db_connection()
        cursor =