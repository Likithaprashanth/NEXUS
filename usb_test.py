import subprocess

print("=" * 55)
print("       USB DEVICE DETECTION SYSTEM")
print("=" * 55)

command = r"""
Get-PnpDevice -PresentOnly |
Where-Object {
    $_.InstanceId -like 'USB\*' -or
    $_.InstanceId -like 'USBSTOR\*'
} |
Select-Object Status, Class, FriendlyName, InstanceId |
Format-List
"""

try:
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", command],
        capture_output=True,
        text=True,
        timeout=30
    )

    if result.returncode == 0:
        if result.stdout.strip():
            print(result.stdout)
        else:
            print("No USB devices found.")
    else:
        print("Detection error:")
        print(result.stderr)

except Exception as error:
    print("Error:", error)

print("\nUSB scan completed.")