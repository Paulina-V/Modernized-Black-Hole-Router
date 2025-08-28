import os
import subprocess
import sys
import venv
import time
import signal
import threading

COMMON_VENV_NAMES = [".venv", "venv", "env"]

def find_or_create_venv(root_dir):
    for name in COMMON_VENV_NAMES:
        possible_path = os.path.join(root_dir, name)
        if os.path.isdir(possible_path):
            print(f"✅ Virtual environment found: {name}")
            return possible_path

    # If none found, create one
    new_venv = os.path.join(root_dir, ".venv")
    print("\n🐍 No virtual environment found. Creating `.venv` ...")
    venv.create(new_venv, with_pip=True)
    return new_venv

def get_venv_python(venv_path):
    if os.name == "nt":
        return os.path.join(venv_path, "Scripts", "python.exe")
    else:
        return os.path.join(venv_path, "bin", "python")

def run_python_script(python_exec, script_path):
    print(f"\n▶️ Running {script_path} ...")
    result = subprocess.run([python_exec, script_path])
    if result.returncode != 0:
        print(f"❌ Error running {script_path}")
        sys.exit(1)

def install_requirements(python_exec, root_dir):
    requirements_path = os.path.join(root_dir, "requirements.txt")
    if os.path.exists(requirements_path):
        print("\n📦 Installing dependencies from requirements.txt ...")
        subprocess.run([python_exec, "-m", "pip", "install", "-r", requirements_path], check=True)
    else:
        print("⚠️ requirements.txt not found. Skipping dependency installation.")

def ensure_env_file(target_dir):
    env_path = os.path.join(target_dir, ".env")
    if not os.path.exists(env_path):
        print("📝 Creating .env file with placeholders. Please update with your actual credentials.")
        with open(env_path, "w") as f:
            f.write("# === Database ===\n")
            f.write("DATABASE_URL=postgresql://username:password@localhost:5432/dbname\n\n")
            f.write("# === Flask secret key for sessions ===\n")
            f.write("SECRET_KEY=your-secret-key-here\n\n")
            f.write("# === JWT configuration (for token-based auth/scripting) ===\n")
            f.write("JWT_SECRET=your-jwt-secret-here\n")
            f.write("JWT_ALGORITHM=HS256\n")
    else:
        print("✅ .env file already exists.")

def run_fake_sdn(python_exec, backend_dir):
    """Run the fake SDN controller in a separate process"""
    fake_sdn_path = os.path.join(backend_dir, "fake_sdn.py")
    print(f"\n🔧 Starting fake SDN controller on port 5001...")
    return subprocess.Popen([python_exec, fake_sdn_path])

def run_main_app(python_exec, backend_dir):
    """Run the main Flask application"""
    app_path = os.path.join(backend_dir, "app.py")
    print(f"\n🚀 Starting main Flask app on port 8080...")
    return subprocess.Popen([python_exec, app_path])

def signal_handler(signum, frame):
    """Handle shutdown signals gracefully"""
    print("\n🛑 Received shutdown signal. Stopping all services...")
    sys.exit(0)

def main():
    print("🚀 Starting the setup process with fake SDN controller...")

    root_dir = os.path.dirname(os.path.abspath(__file__))              # project-root/
    backend_dir = os.path.join(root_dir, "backend")                    # project-root/backend/

    # Set up signal handlers for graceful shutdown
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    # Step 0: Detect or create virtual environment
    venv_path = find_or_create_venv(root_dir)
    venv_python = get_venv_python(venv_path)

    # Step 1: Set up .env and requirements
    ensure_env_file(root_dir)
    install_requirements(venv_python, root_dir)

    # Step 2: Run backend/db/create_tables.py
    create_tables_path = os.path.join(backend_dir, "db", "create_tables.py")
    run_python_script(venv_python, create_tables_path)

    # Step 3: Run backend/db/data/datagen.py and loadData.py
    datagen_path = os.path.join(backend_dir, "db", "data", "datagen.py")
    load_data_path = os.path.join(backend_dir, "db", "data", "loadData.py")
    run_python_script(venv_python, datagen_path)
    run_python_script(venv_python, load_data_path)

    # Step 4: Run backend/create_test_users.py
    test_users_path = os.path.join(backend_dir, "create_test_users.py")
    run_python_script(venv_python, test_users_path)

    # Step 5: Start both services
    print("\n🚀 Starting both services...")
    
    # Start fake SDN controller first
    sdn_process = run_fake_sdn(venv_python, backend_dir)
    
    # Give the SDN controller a moment to start
    time.sleep(2)
    
    # Start main Flask app
    app_process = run_main_app(venv_python, backend_dir)
    
    print("\n✅ Both services are starting...")
    print("🌐 Main app will be available at: http://127.0.0.1:8080")
    print("🔧 Fake SDN controller running on: http://127.0.0.1:5001")
    print("📝 Press Ctrl+C to stop both services")
    
    try:
        # Wait for both processes
        sdn_process.wait()
        app_process.wait()
    except KeyboardInterrupt:
        print("\n🛑 Stopping services...")
        sdn_process.terminate()
        app_process.terminate()
        sdn_process.wait()
        app_process.wait()
        print("✅ Services stopped")

if __name__ == "__main__":
    main() 