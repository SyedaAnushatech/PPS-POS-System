import os
import secrets
from datetime import datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP, InvalidOperation
from functools import wraps
from io import BytesIO
from fpdf import FPDF

from authlib.integrations.flask_client import OAuth
from flask import (
    Flask, abort, flash, g, redirect, render_template,
    request, send_file, session, url_for
)
from fpdf import FPDF
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

from models import Category, Order, OrderItem, Payment, Product, User, db

# =========================================================
# 1. APP CONFIG & INITIALIZATION
# =========================================================
STORE = "AAS Groceries Mart"
GST = Decimal("0.18")
MAX_DISCOUNT = 20

app = Flask(__name__)
default_db = "sqlite:////tmp/pos.db" if os.getenv("VERCEL") else "sqlite:///pos.db"
app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY", "aas-groceries-mart-secret-key-2026"),
    SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", default_db),
)
db.init_app(app)
IMG_DIR = os.path.join(app.static_folder, "products")

# Google OAuth Setup
import os
from dotenv import load_dotenv

load_dotenv()

oauth = OAuth(app)

google = oauth.register(
    name="google",
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)

# =========================================================
# 2. HELPERS, HOOKS & DECORATORS
# =========================================================
def money(v):
    return Decimal(str(v)).quantize(Decimal("0.01"), ROUND_HALF_UP)

def save(message):
    try:
        db.session.commit()
        flash(message)
    except IntegrityError:
        db.session.rollback()
        flash("Not saved: that name or SKU already exists.")

def home_url():
    return url_for("dashboard" if g.user.role == "admin" else "billing")

def login_required(role=None):
    def wrap(f):
        @wraps(f)
        def inner(*a, **k):
            if not g.user:
                return redirect(url_for("login"))
            if role and g.user.role != role:
                abort(403)
            return f(*a, **k)
        return inner
    return wrap

@app.before_request
def guard():
    g.user = db.session.get(User, session.get("uid", 0))
    if g.user and not g.user.active:
        g.user = None
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST":
        sent = request.form.get("csrf") or request.headers.get("X-CSRF")
        if sent != session["csrf"]:
            abort(400, "Page expired. Refresh and try again.")

@app.context_processor
def shared():
    return dict(store=STORE, csrf=session.get("csrf"))


# =========================================================
# 3. AUTHENTICATION ROUTES
# =========================================================
@app.route("/")
@login_required()
def home():
    return redirect(home_url())

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    error_field = None
    last_ident = ""

    if request.method == "POST":
        ident = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        last_ident = ident

        u = User.query.filter(
            (User.username == ident) | (User.email == ident)
        ).first()

        if not u:
            error = "You are not registered yet. Please register first."
            error_field = "both"
        elif not u.active:
            error = "Your account has been disabled by the admin."
            error_field = "username"
        elif not check_password_hash(u.password, pw):
            error = "Incorrect password. Please try again."
            error_field = "password"
        else:
            session.clear()
            session["uid"] = u.id
            return redirect(url_for("home"))

    return render_template(
        "login.html",
        error=error,
        error_field=error_field,
        last_ident=last_ident,
    )

@app.route("/login/google")
def google_login():
    redirect_uri = url_for("google_callback", _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route("/login/google/callback")
def google_callback():
    try:
        token = google.authorize_access_token()
        user_info = token.get("userinfo") or google.userinfo(token=token)
    except Exception as e:
        flash(f"Google login error: {e}")
        return redirect(url_for("login"))

    email = user_info.get("email") if user_info else None
    if not email:
        flash("Google se email nahi mil saka.")
        return redirect(url_for("login"))

    u = User.query.filter_by(email=email).first()
    if not u:
        base_name = user_info.get("name") or email.split("@")[0]
        username = base_name.strip()
        counter = 1
        while User.query.filter_by(username=username).first():
            username = f"{base_name}_{counter}"
            counter += 1
        u = User(username=username, email=email, role="cashier", active=True)
        u.set_password(secrets.token_hex(12))
        db.session.add(u)
        db.session.commit()
    elif not u.active:
        flash("Yeh account admin ne disable kar diya hai.")
        return redirect(url_for("login"))

    session.clear()
    session["uid"] = u.id
    return redirect(url_for("home"))

@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "").strip()
    pw = request.form.get("password", "")
    email = request.form.get("email", "").strip() or None
    if not username or len(pw) < 6:
        flash("Full Name likhein aur Password kam az kam 6 characters ka rakhein.")
        return redirect(url_for("login") + "#register")
    if User.query.filter_by(username=username).first():
        flash("Yeh naam pehle se maujood hai. Agar pehle register kiya tha to seedha Login karein.")
        return redirect(url_for("login"))
    if email and User.query.filter_by(email=email).first():
        flash("Yeh email pehle se registered hai. Seedha Login karein.")
        return redirect(url_for("login"))
    u = User(username=username, email=email, role="cashier", active=True)
    u.set_password(pw)
    db.session.add(u)
    db.session.commit()
    flash("Account hamesha ke liye ban gaya! Ab aap jab chahein login kar sakte hain.")
    return redirect(url_for("login"))

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# =========================================================
# 4. DASHBOARD
# =========================================================
@app.route("/dashboard")
@login_required("admin")
def dashboard():
    low = Product.query.filter(Product.active, Product.stock < Product.min_stock).all()
    today_date = datetime.now().date()
    today_start = datetime.combine(today_date, datetime.min.time())
    today_orders = Order.query.filter(Order.created >= today_start).all()

    # 1. This Week (Last 7 days real sales)
    week_labels, week_data = [], []
    for i in range(6, -1, -1):
        d = today_date - timedelta(days=i)
        d_start = datetime.combine(d, datetime.min.time())
        d_end = d_start + timedelta(days=1)
        day_total = sum(
            float(o.total) for o in Order.query.filter(Order.created >= d_start, Order.created < d_end).all()
        )
        week_labels.append(d.strftime("%a"))
        week_data.append(round(day_total, 2))

    # 2. This Month (Weekly buckets of current month)
    month_start = today_start.replace(day=1)
    month_orders = Order.query.filter(Order.created >= month_start).all()
    month_revenue = sum(float(o.total) for o in month_orders)
    month_labels = ["Week 1", "Week 2", "Week 3", "Week 4+"]
    month_data = [0.0, 0.0, 0.0, 0.0]
    for o in month_orders:
        idx = min((o.created.day - 1) // 7, 3)
        month_data[idx] = round(month_data[idx] + float(o.total), 2)

    # 3. Today (Hourly buckets)
    hour_labels = ["9 AM", "12 PM", "3 PM", "6 PM", "9 PM+"]
    hour_data = [0.0, 0.0, 0.0, 0.0, 0.0]
    for o in today_orders:
        h = o.created.hour
        if h < 12:
            idx = 0
        elif h < 15:
            idx = 1
        elif h < 18:
            idx = 2
        elif h < 21:
            idx = 3
        else:
            idx = 4
        hour_data[idx] = round(hour_data[idx] + float(o.total), 2)

    chart_data = {
        "week": {"labels": week_labels, "data": week_data},
        "month": {"labels": month_labels, "data": month_data},
        "today": {"labels": hour_labels, "data": hour_data},
    }

    return render_template(
        "dashboard.html",
        low=low,
        count=len(today_orders),
        sales=sum(float(o.total) for o in today_orders),
        monthly_revenue=month_revenue,
        products=Product.query.filter_by(active=True).count(),
        chart_data=chart_data,
    )

# =========================================================
# 5. PRODUCTS & CATEGORIES
# =========================================================
@app.route("/products", methods=["GET", "POST"])
@login_required("admin")
def products():
    if request.method == "POST":
        f = request.form
        p = db.session.get(Product, int(f["id"])) if f.get("id") else Product()
        try:
            cost, price = money(f["cost"]), money(f["price"])
            stock, low = int(f["stock"]), int(f["min_stock"])
            if min(cost, price, stock, low) < 0:
                raise ValueError
        except (ValueError, InvalidOperation):
            flash("Prices and quantities must be positive numbers.")
            return redirect(url_for("products"))
        p.name = f["name"].strip()
        p.sku = f["sku"].strip()
        p.category_id = int(f["category"])
        p.cost, p.price, p.stock, p.min_stock = cost, price, stock, low
        db.session.add(p)
        img = request.files.get("image")
        if img and img.filename:
            os.makedirs(IMG_DIR, exist_ok=True)
            img.save(os.path.join(IMG_DIR, secure_filename(p.sku) + ".jpg"))
        save("Product saved.")
        return redirect(url_for("products"))

    return render_template(
        "products.html",
        items=Product.query.filter_by(active=True).all(),
        cats=Category.query.all(),
        edit=db.session.get(Product, request.args.get("edit", 0, type=int)),
    )

@app.post("/products/<int:pid>/refill")
@login_required("admin")
def refill_product(pid):
    p = db.get_or_404(Product, pid)
    try:
        qty = int(request.form.get("qty", 0))
    except ValueError:
        qty = 0
    if qty > 0:
        p.stock += qty
        db.session.commit()
        flash(f"{p.name} mein +{qty} stock add ho gaya! (New stock: {p.stock})")
    return redirect(request.referrer or url_for("products"))

@app.post("/products/<int:pid>/delete")
@login_required("admin")
def delete_product(pid):
    db.get_or_404(Product, pid).active = False
    save("Product deleted.")
    return redirect(url_for("products"))

@app.post("/categories")
@login_required("admin")
def categories():
    f = request.form
    c = db.session.get(Category, int(f["id"])) if f.get("id") else Category()
    if f.get("action") == "delete":
        if Product.query.filter_by(category_id=c.id).first():
            flash("Category has products (or sales history), so it cannot be deleted.")
        else:
            db.session.delete(c)
            save("Category deleted.")
    elif f["name"].strip():
        c.name = f["name"].strip()
        db.session.add(c)
        save("Category saved.")
    return redirect(url_for("products"))


# =========================================================
# 6. SETTINGS, PASSWORD & USERS
# =========================================================
@app.route("/settings")
@login_required()
def settings():
    users_list = User.query.order_by(User.id).all() if g.user.role == "admin" else []
    return render_template("settings.html", users=users_list)

@app.route("/password", methods=["GET", "POST"])
@login_required()
def password():
    if g.user.role != "admin":
        flash("Sirf admin password change kar sakta hai.")
        return redirect(url_for("settings"))
    if request.method == "GET":
        return redirect(url_for("settings"))
    # Apna password change POST logic yahan rakhein
    return redirect(url_for("settings"))

@app.route("/users", methods=["GET", "POST"])
@login_required("admin")
def users():
    if request.method == "POST":
        f = request.form
        u = db.session.get(User, int(f["id"])) if f.get("id") else User(username=f["username"].strip())
        if u.id == g.user.id:
            flash("Use the Password page for your own account.")
        elif (not u.id or f["password"]) and len(f["password"]) < 6:
            flash("Password needs 6+ characters.")
        elif not u.username:
            flash("Username is required.")
        else:
            u.role = "admin" if f["role"] == "admin" else "cashier"
            u.active = f["active"] == "1"
            if f["password"]:
                u.set_password(f["password"])
            db.session.add(u)
            save("Account saved.")
        return redirect(url_for("users"))
    return render_template("users.html", users=User.query.all())

@app.post("/users/<int:uid>/delete")
@login_required("admin")
def delete_user(uid):
    u = db.get_or_404(User, uid)
    if u.username.lower() in ("admin", "cashier"):
        flash("Main admin aur cashier accounts delete nahi ho sakte.")
        return redirect(url_for("settings"))
    if u.id == g.user.id:
        flash("Aap apna current login account delete nahi kar sakte.")
        return redirect(url_for("settings"))
    db.session.delete(u)
    db.session.commit()
    flash(f"Account '{u.username}' delete ho gaya.")
    return redirect(url_for("settings"))


# =========================================================
# 7. BILLING, CHECKOUT & RECEIPTS
# =========================================================
@app.route("/billing")
@login_required()
def billing():
    data = [
        dict(id=p.id, name=p.name, sku=p.sku, price=float(p.price), stock=p.stock, cat=p.category.name)
        for p in Product.query.filter_by(active=True)
    ]
    return render_template("billing.html", products=data, gst=float(GST), limit=MAX_DISCOUNT)

@app.post("/checkout")
@login_required()
def checkout():
    try:
        d = request.get_json()
        if not d["items"]:
            raise ValueError("Cart is empty.")
        order, sub = Order(user_id=g.user.id), Decimal(0)
        for pid, qty in d["items"]:
            p, qty = db.session.get(Product, int(pid)), int(qty)
            if not p or not p.active or qty < 1:
                raise ValueError("Invalid cart item.")
            changed = Product.query.filter(Product.id == p.id, Product.stock >= qty).update(
                {Product.stock: Product.stock - qty}
            )
            if not changed:
                raise ValueError(f"Not enough stock for {p.name}.")
            order.items.append(OrderItem(product_id=p.id, qty=qty, price=p.price, cost=p.cost))
            sub += p.price * qty
        value = Decimal(str(d["discount"] or 0))
        disc = money(sub * value / 100 if d["type"] == "percent" else value)
        limit = sub if g.user.role == "admin" else money(sub * MAX_DISCOUNT / 100)
        if value < 0 or disc > limit:
            raise ValueError("Discount is above your allowed limit.")
        tax = money((sub - disc) * GST)
        total = sub - disc + tax
        method = d["method"]
        if method not in ("Cash", "Card", "Wallet/QR"):
            raise ValueError("Choose a payment method.")
        received = money(d["received"] or 0) if method == "Cash" else total
        if received < total:
            raise ValueError("Cash received is less than the total.")
        order.subtotal, order.discount, order.tax, order.total = sub, disc, tax, total
        order.payment = Payment(method=method, received=received, change=received - total)
        db.session.add(order)
        db.session.commit()
        return {"url": url_for("receipt", oid=order.id)}
    except (ValueError, KeyError, TypeError, InvalidOperation) as e:
        db.session.rollback()
        return {"error": str(e) if isinstance(e, ValueError) else "Invalid input."}, 400

def own_order(oid):
    o = db.get_or_404(Order, oid)
    if g.user.role != "admin" and o.user_id != g.user.id:
        abort(403)
    return o

def summary(o):
    return [
        ("Subtotal", o.subtotal), ("Discount", o.discount), ("GST", o.tax), ("Total", o.total),
        (f"Paid ({o.payment.method})", o.payment.received), ("Change", o.payment.change),
    ]

@app.route("/receipt/<int:oid>")
@login_required()
def receipt(oid):
    o = own_order(oid)
    return render_template("receipt.html", o=o, rows=summary(o))

@app.route("/receipt/<int:oid>/pdf")
@login_required()
def receipt_pdf(oid):
    o = own_order(oid)
    pdf = FPDF(format=(80, 120 + 6 * len(o.items)))
    pdf.set_margin(5)
    pdf.add_page()

    def line(txt):
        txt = txt.encode("latin-1", "replace").decode("latin-1")
        pdf.multi_cell(0, 5, txt, new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Courier", "B", 12)
    line(STORE)
    pdf.set_font("Courier", "", 9)
    line(f"Order #{o.id}\n{o.created:%d-%m-%Y %H:%M}\nCashier: {o.cashier.username}\n" + "-" * 32)
    for i in o.items:
        line(f"{i.product.name}\n  {i.qty} x {i.price} = {i.qty * i.price}")
    line("-" * 32)
    for label, value in summary(o):
        line(f"{label}: {value}")
    return send_file(BytesIO(bytes(pdf.output())), "application/pdf", True, f"receipt_{o.id}.pdf")


# =========================================================
# 8. REPORTS
# =========================================================
@app.route("/reports")
@login_required("admin")
def reports():
    period = request.args.get("period", "daily")
    start = datetime.combine(datetime.now().date(), datetime.min.time())
    if period == "weekly":
        start -= timedelta(days=start.weekday())
    elif period == "monthly":
        start = start.replace(day=1)
    orders = Order.query.filter(Order.created >= start).all()
    top = {}
    profit = Decimal(0)
    for o in orders:
        profit -= o.discount
        for i in o.items:
            profit += (i.price - i.cost) * i.qty
            top[i.product.name] = top.get(i.product.name, 0) + i.qty
    stock = Product.query.filter_by(active=True).all()
    return render_template(
        "reports.html",
        period=period,
        orders=orders,
        profit=profit,
        revenue=sum(o.total for o in orders),
        stock=stock,
        value=sum(p.cost * p.stock for p in stock),
        top=sorted(top.items(), key=lambda x: -x[1])[:10],
    )


# =========================================================
# 9. DATABASE SEED & RUN
# =========================================================
def seed():
    db.create_all()
    try:
        db.session.execute(text("ALTER TABLE user ADD COLUMN email VARCHAR(120)"))
        db.session.commit()
    except Exception:
        db.session.rollback()

    admin_user = User.query.filter_by(username="admin").first()
    if admin_user:
        if not admin_user.email:
            admin_user.email = "anushawahab567@gmail.com"
            db.session.commit()
        return

    for name, role, mail in (("admin", "admin", "anushawahab567@gmail.com"), ("cashier", "cashier", None)):
        u = User(username=name, role=role, email=mail)
        u.set_password(name + "123")
        db.session.add(u)

    food, drink = Category(name="Groceries"), Category(name="Beverages")
    for name, sku, cat, cost, price, qty in [
        ("Rice 1kg", "1001", food, 280, 340, 40),
        ("Sugar 1kg", "1002", food, 130, 160, 3),
        ("Cola 500ml", "2001", drink, 70, 100, 60),
        ("Mineral Water", "2002", drink, 40, 60, 0),
    ]:
        db.session.add(Product(name=name, sku=sku, category=cat, cost=cost, price=price, stock=qty))
    db.session.commit()


with app.app_context():
    seed()

if __name__ == "__main__":
    app.run(debug=True)