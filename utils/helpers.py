import subprocess

def run_command(command, shell=False, check=False, capture_output=True, text=True):
    """Runs a shell command and returns its output."""
    try:
        result = subprocess.run(command, shell=shell, check=check, capture_output=capture_output, text=text)
        return result.stdout.strip() if capture_output else ""
    except subprocess.CalledProcessError as e:
        return f"Error: {e.stderr.strip()}"
    except FileNotFoundError:
        return f"Error: Command not found: {command[0] if isinstance(command, list) else command.split()[0]}"

def parse_ls_output(output):
    """Parses ls -l output into a more structured format."""
    parsed_lines = []
    for line in output.splitlines():
        parts = line.split(maxsplit=8)
        if len(parts) < 9:
            continue
        permissions, _, user, group, size, month, day, time_year, name = parts
        parsed_lines.append({
            'permissions': permissions,
            'user': user,
            'group': group,
            'size': size,
            'date': f'{month} {day} {time_year}',
            'name': name
        })
    return parsed_lines

def is_writable(permissions):
    """Checks if file permissions indicate world-writability."""
    return 'w' in permissions[7:10]

def is_suid_sgid(permissions):
    """Checks if file permissions indicate SUID or SGID bits are set."""
    return 's' in permissions or 'S' in permissions
