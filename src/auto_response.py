import os
import subprocess

# Path to the SSH configuration file
ssh_config_file = "/etc/ssh/sshd_config.d/50-cloud-init.conf"

# Function to read the SSH configuration file and toggle PasswordAuthentication
def toggle_password_authentication(enable):
    with open(ssh_config_file, "r") as file:
        lines = file.readlines()

    # Check if PasswordAuthentication is already set and modify it
    with open(ssh_config_file, "w") as file:
        for line in lines:
            if line.startswith("PasswordAuthentication"):
                if enable:
                    file.write("PasswordAuthentication yes\n")
                else:
                    file.write("PasswordAuthentication no\n")
            else:
                file.write(line)

    # Add PasswordAuthentication setting if it's not already in the file
    if not any(line.startswith("PasswordAuthentication") for line in lines):
        with open(ssh_config_file, "a") as file:
            if enable:
                file.write("\nPasswordAuthentication yes\n")
            else:
                file.write("\nPasswordAuthentication no\n")

    print(f"PasswordAuthentication set to {'yes' if enable else 'no'}")

    # Restart SSH service to apply changes
    subprocess.run(["sudo", "/etc/init.d/ssh", "restart"], check=True)
    print("SSH service restarted.")

# Prompt the user to enable or disable PasswordAuthentication
def main():
    choice = input("Do you want to enable PasswordAuthentication? (yes/no): ").strip().lower()
    
    if choice == "yes":
        toggle_password_authentication(True)
    elif choice == "no":
        toggle_password_authentication(False)
    else:
        print("Invalid choice. Please enter 'yes' or 'no'.")

if __name__ == "__main__":
    # Ensure the script is run with root privileges
    if os.geteuid() != 0:
        print("This script must be run as root.")
        exit(1)

    main()