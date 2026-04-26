"""
SmartCart AI – Flask Application
==================================
REST API endpoints:
  POST /api/auth/register
  POST /api/auth/login
  POST /api/auth/logout
  GET  /api/products
  GET  /api/products/<id>
  GET  /api/recommend
  GET  /api/trending
  GET  /api/search
  GET  /api/cart
  POST /api/cart
  PUT  /api/cart/<id>
  DELETE /api/cart/<id>
  GET  /api/wishlist
  POST /api/wishlist
  DELETE /api/wishlist/<id>
  POST /api/reviews
  GET  /api/similar/<id>
  POST /api/track
  GET  /api/admin/analytics
  GET  /api/admin/users
"""

import os, sys, json, logging
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, request, jsonify, send_from_directory, session
from flask_cors import CORS
from flask_login import (LoginManager, login_user, logout_user,
                         login_required, current_user)
from werkzeug.security import generate_password_hash

# Ensure backend package is on path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from backend.models import db, User, CartItem, WishlistItem, Review, UserActivity, Order
from backend.recommender import get_recommender

# ─────────────────────────────────────────────────────────────────────────────
# APP FACTORY
# ─────────────────────────────────────────────────────────────────────────────
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def create_app():
    app = Flask(
        __name__,
        static_folder=os.path.join(BASE_DIR, "static"),
        template_folder=os.path.join(BASE_DIR, "templates")
    )
    app.config.update(
        SECRET_KEY="smartcart-secret-key-2024-xK9pL2",
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{os.path.join(BASE_DIR, 'smartcart.db')}",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SESSION_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_DURATION=timedelta(days=30)
    )
    CORS(app, supports_credentials=True, resources={r"/api/*": {"origins": "*"}})

    db.init_app(app)

    login_manager = LoginManager(app)
    login_manager.login_view = "serve_index"

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    @login_manager.unauthorized_handler
    def unauthorized():
        return jsonify({"error": "Authentication required"}), 401

    with app.app_context():
        db.create_all()
        _seed_test_users()

    # ── Lazy-load recommender ─────────────────────────────────────────────────
    rec = None
    def get_rec():
        nonlocal rec
        if rec is None:
            rec = get_recommender()
        return rec

    # ── Decorators ────────────────────────────────────────────────────────────
    def admin_required(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if not current_user.is_authenticated or not current_user.is_admin:
                return jsonify({"error": "Admin access required"}), 403
            return f(*args, **kwargs)
        return decorated

    # ─────────────────────────────────────────────────────────────────────────
    # STATIC / SPA SERVING
    # ─────────────────────────────────────────────────────────────────────────
    @app.route("/", defaults={"path": ""})
    @app.route("/<path:path>")
    def serve_index(path):
        static_file = os.path.join(BASE_DIR, "static", path)
        if path and os.path.exists(static_file):
            return send_from_directory(os.path.join(BASE_DIR, "static"), path)
        return send_from_directory(os.path.join(BASE_DIR, "static"), "index.html")

    # ─────────────────────────────────────────────────────────────────────────
    # AUTH ENDPOINTS
    # ─────────────────────────────────────────────────────────────────────────
    @app.route("/api/auth/register", methods=["POST"])
    def register():
        data = request.get_json() or {}
        required = ["username", "email", "password"]
        for field in required:
            if not data.get(field):
                return jsonify({"error": f"'{field}' is required"}), 400

        if User.query.filter_by(username=data["username"]).first():
            return jsonify({"error": "Username already taken"}), 409
        if User.query.filter_by(email=data["email"]).first():
            return jsonify({"error": "Email already registered"}), 409

        # Generate sequential user_id
        count   = User.query.count()
        user_id = f"U{count + 10000:05d}"

        user = User(
            user_id    = user_id,
            username   = data["username"],
            email      = data["email"],
            full_name  = data.get("full_name", data["username"]),
            age        = data.get("age"),
            gender     = data.get("gender"),
            city       = data.get("city", ""),
            preferred_categories=data.get("preferred_categories", ""),
        )
        user.set_password(data["password"])
        db.session.add(user)
        db.session.commit()
        login_user(user, remember=True)
        return jsonify({"message": "Registered successfully", "user": user.to_dict()}), 201

    @app.route("/api/auth/login", methods=["POST"])
    def login():
        data = request.get_json() or {}
        identifier = data.get("username") or data.get("email", "")
        password   = data.get("password", "")

        user = (User.query.filter_by(username=identifier).first() or
                User.query.filter_by(email=identifier).first())
        if not user or not user.check_password(password):
            return jsonify({"error": "Invalid credentials"}), 401
        if not user.is_active:
            return jsonify({"error": "Account is deactivated"}), 403

        login_user(user, remember=True)
        return jsonify({"message": "Login successful", "user": user.to_dict()})

    @app.route("/api/auth/logout", methods=["POST"])
    @login_required
    def logout():
        logout_user()
        return jsonify({"message": "Logged out"})

    @app.route("/api/auth/me", methods=["GET"])
    def me():
        if current_user.is_authenticated:
            return jsonify({"user": current_user.to_dict(), "authenticated": True})
        return jsonify({"authenticated": False})

    @app.route("/api/auth/profile", methods=["PUT"])
    @login_required
    def update_profile():
        data = request.get_json() or {}
        for field in ["full_name", "city", "state", "age", "preferred_categories"]:
            if field in data:
                setattr(current_user, field, data[field])
        db.session.commit()
        return jsonify({"message": "Profile updated", "user": current_user.to_dict()})

    # ─────────────────────────────────────────────────────────────────────────
    # PRODUCT ENDPOINTS
    # ─────────────────────────────────────────────────────────────────────────
    @app.route("/api/products", methods=["GET"])
    def products():
        r = get_rec()
        args        = request.args
        category    = args.get("category")
        min_price   = args.get("min_price", type=float)
        max_price   = args.get("max_price", type=float)
        min_rating  = args.get("min_rating", type=float)
        sort        = args.get("sort", "popularity")
        page        = args.get("page", 1, type=int)
        per_page    = args.get("per_page", 24, type=int)

        items, total = r.get_products(
            category=category, min_price=min_price, max_price=max_price,
            min_rating=min_rating, sort=sort, page=page, per_page=per_page)

        return jsonify({
            "products": items,
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": (total + per_page - 1) // per_page
        })

    @app.route("/api/products/<product_id>", methods=["GET"])
    def product_detail(product_id):
        r = get_rec()
        product = r.get_product(product_id)
        if not product:
            return jsonify({"error": "Product not found"}), 404

        # Track view
        uid = current_user.user_id if current_user.is_authenticated else "anonymous"
        _track_action(uid, product_id, "view")

        # Reviews
        reviews_db = Review.query.filter_by(product_id=product_id).limit(20).all()
        reviews = [{"user": Review.query.get(rv.id) and rv.user.username,
                    "rating": rv.rating, "comment": rv.comment,
                    "date": rv.created_at.isoformat()} for rv in reviews_db]

        return jsonify({"product": product, "reviews": reviews})

    @app.route("/api/categories", methods=["GET"])
    def categories():
        r = get_rec()
        cats = r.loader.products["category"].unique().tolist()
        return jsonify({"categories": cats})

    # ─────────────────────────────────────────────────────────────────────────
    # RECOMMENDATION ENDPOINTS
    # ─────────────────────────────────────────────────────────────────────────
    @app.route("/api/recommend", methods=["GET"])
    def recommend():
        r   = get_rec()
        n   = request.args.get("n", 20, type=int)
        uid = request.args.get("user_id")
        if not uid and current_user.is_authenticated:
            uid = current_user.user_id

        recs = r.recommend(uid, n=n) if uid else r.get_trending(n=n)
        return jsonify({"recommendations": recs, "user_id": uid})

    @app.route("/api/trending", methods=["GET"])
    def trending():
        r        = get_rec()
        n        = request.args.get("n", 20, type=int)
        category = request.args.get("category")
        items    = r.get_trending(n=n, category=category)
        return jsonify({"trending": items})

    @app.route("/api/similar/<product_id>", methods=["GET"])
    def similar(product_id):
        r = get_rec()
        n = request.args.get("n", 10, type=int)
        return jsonify({"similar": r.similar_items(product_id, n=n)})

    @app.route("/api/search", methods=["GET"])
    def search():
        r     = get_rec()
        query = request.args.get("q", "").strip()
        n     = request.args.get("n", 30, type=int)
        if not query:
            return jsonify({"results": [], "query": query})
        uid   = current_user.user_id if current_user.is_authenticated else None
        results = r.search(query, user_id=uid, n=n)
        return jsonify({"results": results, "query": query})

    @app.route("/api/explain", methods=["GET"])
    def explain():
        r          = get_rec()
        user_id    = request.args.get("user_id")
        product_id = request.args.get("product_id")
        if not user_id or not product_id:
            return jsonify({"explanation": "Personalised for you"}), 200
        explanation = r.explain(user_id, product_id)
        return jsonify({"explanation": explanation})

    # ─────────────────────────────────────────────────────────────────────────
    # CART ENDPOINTS
    # ─────────────────────────────────────────────────────────────────────────
    @app.route("/api/cart", methods=["GET"])
    @login_required
    def get_cart():
        r     = get_rec()
        items = CartItem.query.filter_by(user_id=current_user.id).all()
        result = []
        for item in items:
            p = r.get_product(item.product_id)
            if p:
                result.append({**p, "cart_item_id": item.id, "quantity": item.quantity})
        total = sum(i["price"] * i["quantity"] for i in result)
        return jsonify({"cart": result, "total": round(total, 2), "count": len(result)})

    @app.route("/api/cart", methods=["POST"])
    @login_required
    def add_to_cart():
        data = request.get_json() or {}
        pid  = data.get("product_id")
        qty  = data.get("quantity", 1)
        if not pid:
            return jsonify({"error": "product_id required"}), 400

        existing = CartItem.query.filter_by(
            user_id=current_user.id, product_id=pid).first()
        if existing:
            existing.quantity += qty
        else:
            db.session.add(CartItem(user_id=current_user.id,
                                    product_id=pid, quantity=qty))
        _track_action(current_user.user_id, pid, "add_to_cart")
        db.session.commit()
        return jsonify({"message": "Added to cart"}), 201

    @app.route("/api/cart/<int:item_id>", methods=["PUT"])
    @login_required
    def update_cart(item_id):
        item = CartItem.query.filter_by(
            id=item_id, user_id=current_user.id).first_or_404()
        data = request.get_json() or {}
        item.quantity = max(1, data.get("quantity", item.quantity))
        db.session.commit()
        return jsonify({"message": "Cart updated"})

    @app.route("/api/cart/<int:item_id>", methods=["DELETE"])
    @login_required
    def remove_cart(item_id):
        item = CartItem.query.filter_by(
            id=item_id, user_id=current_user.id).first_or_404()
        db.session.delete(item)
        db.session.commit()
        return jsonify({"message": "Removed from cart"})

    @app.route("/api/cart/checkout", methods=["POST"])
    @login_required
    def checkout():
        r     = get_rec()
        items = CartItem.query.filter_by(user_id=current_user.id).all()
        if not items:
            return jsonify({"error": "Cart is empty"}), 400

        order_items, total = [], 0
        for item in items:
            p = r.get_product(item.product_id)
            if p:
                total += p["price"] * item.quantity
                order_items.append({
                    "product_id": item.product_id,
                    "quantity": item.quantity,
                    "price": p["price"]
                })
                _track_action(current_user.user_id, item.product_id, "purchase")
            db.session.delete(item)

        order = Order(user_id=current_user.id,
                      total=round(total, 2),
                      items_json=json.dumps(order_items))
        db.session.add(order)
        db.session.commit()
        return jsonify({"message": "Order placed successfully",
                        "order_id": order.id, "total": round(total, 2)})

    # ─────────────────────────────────────────────────────────────────────────
    # WISHLIST ENDPOINTS
    # ─────────────────────────────────────────────────────────────────────────
    @app.route("/api/wishlist", methods=["GET"])
    @login_required
    def get_wishlist():
        r     = get_rec()
        items = WishlistItem.query.filter_by(user_id=current_user.id).all()
        result = []
        for item in items:
            p = r.get_product(item.product_id)
            if p:
                result.append({**p, "wishlist_item_id": item.id})
        return jsonify({"wishlist": result, "count": len(result)})

    @app.route("/api/wishlist", methods=["POST"])
    @login_required
    def add_wishlist():
        data = request.get_json() or {}
        pid  = data.get("product_id")
        if not pid:
            return jsonify({"error": "product_id required"}), 400
        if WishlistItem.query.filter_by(user_id=current_user.id, product_id=pid).first():
            return jsonify({"message": "Already in wishlist"})
        db.session.add(WishlistItem(user_id=current_user.id, product_id=pid))
        _track_action(current_user.user_id, pid, "wishlist")
        db.session.commit()
        return jsonify({"message": "Added to wishlist"}), 201

    @app.route("/api/wishlist/<int:item_id>", methods=["DELETE"])
    @login_required
    def remove_wishlist(item_id):
        item = WishlistItem.query.filter_by(
            id=item_id, user_id=current_user.id).first_or_404()
        db.session.delete(item)
        db.session.commit()
        return jsonify({"message": "Removed from wishlist"})

    # ─────────────────────────────────────────────────────────────────────────
    # REVIEWS
    # ─────────────────────────────────────────────────────────────────────────
    @app.route("/api/reviews", methods=["POST"])
    @login_required
    def add_review():
        data = request.get_json() or {}
        pid  = data.get("product_id")
        rat  = data.get("rating")
        if not pid or not rat:
            return jsonify({"error": "product_id and rating required"}), 400
        review = Review(user_id=current_user.id, product_id=pid,
                        rating=float(rat), comment=data.get("comment", ""))
        db.session.add(review)
        _track_action(current_user.user_id, pid, "review")
        db.session.commit()
        return jsonify({"message": "Review submitted"}), 201

    # ─────────────────────────────────────────────────────────────────────────
    # BEHAVIOUR TRACKING
    # ─────────────────────────────────────────────────────────────────────────
    @app.route("/api/track", methods=["POST"])
    def track():
        data = request.get_json() or {}
        uid  = (current_user.user_id if current_user.is_authenticated
                else data.get("user_id", "anon"))
        pid  = data.get("product_id", "")
        act  = data.get("action", "view")
        _track_action(uid, pid, act)
        return jsonify({"tracked": True})

    # ─────────────────────────────────────────────────────────────────────────
    # ADMIN ANALYTICS
    # ─────────────────────────────────────────────────────────────────────────
    @app.route("/api/admin/analytics", methods=["GET"])
    def admin_analytics():
        r    = get_rec()
        data = r.analytics_summary()
        return jsonify(data)

    @app.route("/api/admin/users", methods=["GET"])
    def admin_users():
        users = User.query.order_by(User.signup_date.desc()).limit(100).all()
        return jsonify({"users": [u.to_dict() for u in users]})

    @app.route("/api/admin/orders", methods=["GET"])
    def admin_orders():
        orders = Order.query.order_by(Order.created_at.desc()).limit(200).all()
        return jsonify({"orders": [
            {"id": o.id, "user_id": o.user_id, "total": o.total,
             "status": o.status, "created_at": o.created_at.isoformat()}
            for o in orders
        ]})

    @app.route("/api/admin/evaluate", methods=["GET"])
    def admin_evaluate():
        from backend.recommender import ModelEvaluator
        r   = get_rec()
        ev  = ModelEvaluator(r)
        res = ev.evaluate(n_users=50, top_n=10)
        return jsonify(res)

    # ─────────────────────────────────────────────────────────────────────────
    # HELPERS
    # ─────────────────────────────────────────────────────────────────────────
    def _track_action(user_id, product_id, action):
        try:
            ua = UserActivity(user_id=str(user_id),
                              product_id=str(product_id),
                              action=action)
            db.session.add(ua)
            db.session.commit()
        except Exception:
            db.session.rollback()

    return app


# ─────────────────────────────────────────────────────────────────────────────
# SEED TEST USERS
# ─────────────────────────────────────────────────────────────────────────────
def _seed_test_users():
    """Create demo users if they don't exist."""
    test_users = [
        {"user_id": "U00001", "username": "admin",    "email": "admin@smartcart.ai",
         "password": "Admin@123",   "full_name": "Admin User",    "is_admin": True,
         "city": "Bangalore", "preferred_categories": "Electronics,Books"},
        {"user_id": "U00002", "username": "alice",    "email": "alice@smartcart.ai",
         "password": "Alice@123",   "full_name": "Alice Johnson",  "is_admin": False,
         "city": "Mumbai", "preferred_categories": "Fashion,Beauty"},
        {"user_id": "U00003", "username": "bob",      "email": "bob@smartcart.ai",
         "password": "Bob@123",     "full_name": "Bob Smith",      "is_admin": False,
         "city": "Delhi", "preferred_categories": "Sports,Health"},
        {"user_id": "U00004", "username": "charlie",  "email": "charlie@smartcart.ai",
         "password": "Charlie@123", "full_name": "Charlie Brown",  "is_admin": False,
         "city": "Pune", "preferred_categories": "Electronics,Toys"},
        {"user_id": "U00005", "username": "demo",     "email": "demo@smartcart.ai",
         "password": "Demo@123",    "full_name": "Demo User",      "is_admin": False,
         "city": "Hyderabad", "preferred_categories": "Grocery,Health"},
    ]
    for td in test_users:
        if not User.query.filter_by(username=td["username"]).first():
            u = User(
                user_id=td["user_id"], username=td["username"],
                email=td["email"], full_name=td["full_name"],
                is_admin=td.get("is_admin", False),
                city=td.get("city", ""),
                preferred_categories=td.get("preferred_categories", ""),
                signup_date=datetime.utcnow()
            )
            u.set_password(td["password"])
            db.session.add(u)
    db.session.commit()


# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────
app = create_app()

if __name__ == "__main__":
    log.info("Starting SmartCart AI on http://0.0.0.0:5000")
    app.run(host="0.0.0.0", port=5000, debug=False)
