import os
import subprocess
import sys
import venv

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

def main():
    print("🚀 Starting the setup process...")

    root_dir = os.path.dirname(os.path.abspath(__file__))              # project-root/
    backend_dir = os.path.join(root_dir, "backend")                    # project-root/backend/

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

    # Step 5: Run backend/app.py
    app_path = os.path.join(backend_dir, "app.py")
    print("\n🚀 Starting the app ...")
    subprocess.run([venv_python, app_path])

if __name__ == "__main__":
    main()