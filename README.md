# Employee Onboarding

A desktop onboarding form for new employees on Linux, built with **Python + GTK3**. It needs no extra packages on Ubuntu.

![theme](https://img.shields.io/badge/theme-%2376B900-76B900) ![python](https://img.shields.io/badge/python-3.8%2B-blue)

## Features
- **One form** collects personal details, account, position, access groups, equipment and an SSH key.
- **Reads data from the local computer**:
  - hostname, OS, kernel, IP/MAC, CPU, RAM, disk and the logged-in user
  - existing users, which feed the username check and the manager list
  - existing groups, which feed the access-group checklist
- **Inline validation**: invalid fields turn red as you type, and a progress bar counts the required fields.
- **Password**: a live rules checklist, a strength meter and a strong-password generator. Only a SHA-512 hash is stored.
- **Conditional fields**: contractors and interns get a contract end date, which becomes the account expiry date.
- **Optional SSH public key**: the form validates it and installs it into `authorized_keys`.
- **Auto-saved draft** with resume on the next launch. Passwords are never saved to the draft.
- **Optional real Linux account**: the form creates it through `pkexec` (`useradd` + groups + expiry), and the user must change the password at first login.
- **Registered employees** tab with search and sorting.
- Shortcuts: `Ctrl+Enter` submits, `Ctrl+S` saves the draft, `Ctrl+G` generates a password.

## Run
```bash
python3 onboarding_gui.py        # desktop GUI
./onboarding.sh                  # terminal (curses) version
```
Requirements: Linux with GTK3 and PyGObject (`python3-gi`, preinstalled on Ubuntu) and `openssl`.

## Data
Records are saved to `employees.csv` (mode 600) next to the script. Real user data is excluded from git by `.gitignore`.
