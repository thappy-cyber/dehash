#!/bin/bash

# Define colors for output
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${GREEN}[*] Installing Dehash CLI...${NC}"

# 1. Make the main script executable
chmod +x dehash.py

# 2. Check for dependencies (optional but recommended)
pip3 install colorama

# 3. Create the global command (symbolic link)
# This points 'dehash' to your script's current location
sudo ln -sf "$(pwd)/dehash.py" /usr/local/bin/dehash

if [ $? -eq 0 ]; then
    echo -e "${GREEN}[+] Installation successful!${NC}"
    echo -e "${GREEN}[+] You can now run the tool by typing 'dehash' in any terminal.${NC}"
else
    echo -e "${RED}[!] Installation failed. Please check permissions.${NC}"
fi