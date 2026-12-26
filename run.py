"""Start the development server: python run.py"""

from app import create_app
from app.config import DEBUG, RADIUS_PORT, RADIUS_SERVER

app = create_app()

if __name__ == "__main__":
    print("QUEST Identity-Based ZTNA")
    print(f"  FreeRADIUS : {RADIUS_SERVER}:{RADIUS_PORT}")
    print("  Login      : http://127.0.0.1:5000/")
    print("  SOC admin  : http://127.0.0.1:5000/monitoring/login")
    print("  Health     : http://127.0.0.1:5000/health")
    app.run(host="0.0.0.0", port=5000, debug=DEBUG, use_reloader=False)
