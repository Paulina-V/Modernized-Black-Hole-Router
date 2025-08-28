#!/bin/bash
set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}🚀 Starting Modernizing Black Hole with Fake SDN Controller...${NC}"

# Get the directory where this script is located
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$SCRIPT_DIR/backend"

# Check if we're in a virtual environment
if [[ "$VIRTUAL_ENV" == "" ]]; then
    echo -e "${YELLOW}⚠️  No virtual environment detected. Please activate one first.${NC}"
    echo -e "${YELLOW}   You can run: python start.py (which will create one)${NC}"
    exit 1
fi

# Function to cleanup background processes on exit
cleanup() {
    echo -e "\n${YELLOW}🛑 Stopping all services...${NC}"
    if [[ ! -z "$SDN_PID" ]]; then
        echo -e "${BLUE}   Stopping fake SDN controller (PID: $SDN_PID)${NC}"
        kill $SDN_PID 2>/dev/null || true
    fi
    if [[ ! -z "$APP_PID" ]]; then
        echo -e "${BLUE}   Stopping main Flask app (PID: $APP_PID)${NC}"
        kill $APP_PID 2>/dev/null || true
    fi
    echo -e "${GREEN}✅ All services stopped${NC}"
    exit 0
}

# Set up signal handlers
trap cleanup SIGINT SIGTERM

# Check if required files exist
if [[ ! -f "$BACKEND_DIR/fake_sdn.py" ]]; then
    echo -e "${RED}❌ fake_sdn.py not found in $BACKEND_DIR${NC}"
    exit 1
fi

if [[ ! -f "$BACKEND_DIR/app.py" ]]; then
    echo -e "${RED}❌ app.py not found in $BACKEND_DIR${NC}"
    exit 1
fi

# Change to backend directory
cd "$BACKEND_DIR"

echo -e "${BLUE}📁 Working directory: $(pwd)${NC}"

# Start fake SDN controller in background
echo -e "${GREEN}🔧 Starting fake SDN controller on port 5001...${NC}"
python fake_sdn.py &
SDN_PID=$!
echo -e "${GREEN}   Fake SDN controller started with PID: $SDN_PID${NC}"

# Wait a moment for SDN controller to start
sleep 2

# Check if SDN controller is running
if ! kill -0 $SDN_PID 2>/dev/null; then
    echo -e "${RED}❌ Fake SDN controller failed to start${NC}"
    exit 1
fi

# Start main Flask app in background
echo -e "${GREEN}🚀 Starting main Flask app on port 8080...${NC}"
python app.py &
APP_PID=$!
echo -e "${GREEN}   Main Flask app started with PID: $APP_PID${NC}"

# Wait a moment for Flask app to start
sleep 3

# Check if Flask app is running
if ! kill -0 $APP_PID 2>/dev/null; then
    echo -e "${RED}❌ Main Flask app failed to start${NC}"
    cleanup
    exit 1
fi

echo -e "${GREEN}✅ Both services are running!${NC}"
echo -e "${BLUE}🌐 Main app: http://127.0.0.1:8080${NC}"
echo -e "${BLUE}🔧 Fake SDN: http://127.0.0.1:5001${NC}"
echo -e "${YELLOW}📝 Press Ctrl+C to stop both services${NC}"

# Wait for either process to exit
wait 