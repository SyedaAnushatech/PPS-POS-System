from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash

db = SQLAlchemy()
Money = db.Numeric(12, 2)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=True)  # <-- YEH LINE ADD KAREIN
    password = db.Column(db.String(255), nullable=True)             # <-- nullable=True KAREIN
    role = db.Column(db.String(10), nullable=False)
    active = db.Column(db.Boolean, default=True)

    def set_password(self, raw):
        self.password = generate_password_hash(raw, method="pbkdf2:sha256")

class Category(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), unique=True, nullable=False)

class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    sku = db.Column(db.String(50), unique=True, nullable=False)
    category_id = db.Column(db.ForeignKey("category.id"), nullable=False)
    category = db.relationship(Category)
    cost = db.Column(Money, nullable=False)
    price = db.Column(Money, nullable=False)
    stock = db.Column(db.Integer, nullable=False)
    min_stock = db.Column(db.Integer, default=5)
    active = db.Column(db.Boolean, default=True)

class Order(db.Model):
    __tablename__ = "orders"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("user.id"), nullable=False)
    created = db.Column(db.DateTime, default=datetime.now)
    subtotal, discount, tax, total = (db.Column(Money) for _ in range(4))
    cashier = db.relationship(User)
    items = db.relationship("OrderItem")
    payment = db.relationship("Payment", uselist=False)

class OrderItem(db.Model):
    __tablename__ = "order_items"
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.ForeignKey("orders.id"), nullable=False)
    product_id = db.Column(db.ForeignKey("product.id"), nullable=False)
    product = db.relationship(Product)
    qty = db.Column(db.Integer)
    price = db.Column(Money)
    cost = db.Column(Money)

class Payment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.ForeignKey("orders.id"), nullable=False)
    method = db.Column(db.String(20))
    received = db.Column(Money)
    change = db.Column(Money)
