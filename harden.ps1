<#
File: harden.ps1
Author: Larry Dodd
Purpose: Hardening menu for Windows labs
#>

# =========================
# Variables Section - START
# =========================
$MaxPasswordAge = 60  # maximum days before a password must be changed
$MinPasswordAge    = 10   # minimum days a password must be used
$MinPasswordLength = 10   # minimum length of passwords
$PasswordHistory   = 20   # number of previous passwords remembered
$LockoutThreshold  = 5    # bad logon attempts before lockout
$LockoutDuration   = 10   # minutes an account remains locked
$LockoutWindow     = 10   # minutes in which bad logons are counted
$TempPassword      = '1CyberPatriot!'  # temporary password for new or reset accounts
$PasswordNeverExpires = $false  # Set to $false so passwords expire normally
$UserCannotChangePassword = $false  # Set to $false so users can change their own passwords
$DisabledGuest = $true  # Set to $true to disable the built-in Guest account
$SecAdminDisabled = $true  # Set to $true to disable the built-in Administrator account
# =======================
# Variables Section - END
# =======================
if ($DisabledGuest) {
    try {
        Disable-LocalUser -Name "Guest"
        Write-Host "Built-in Guest account has been disabled."
    } catch {
        Write-Host "Failed to disable Guest account: $_"
    }
}
if ($SecAdminDisabled) {
    try {
        Disable-LocalUser -Name "Administrator"
        Write-Host "Built-in Administrator account has been disabled."
    } catch {
        Write-Host "Failed to disable Administrator account: $_"
    }
}
# ...existing code...
# Check for Administrator privileges and relaunch if not elevated
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
    Write-Host "Restarting script as Administrator..."
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "powershell.exe"
    $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    $psi.Verb = "runas"
    try {
        [System.Diagnostics.Process]::Start($psi) | Out-Null
    } catch {
        Write-Host "Failed to restart as Administrator. Exiting."
    }
    exit
}
# ...existing code...
# Define menu options
Write-Host "Please select an option from the menu below to proceed:"
Write-Host "==============================="
Write-Host "`nAvailable Functions:"
Write-Host "1.  Document-System"
Write-Host "2.  Enable-Updates"
Write-Host "3.  User-Auditing"
Write-Host "4.  Account-Policies"
Write-Host "5.  Local-Policies"
Write-Host "6.  Defensive-Countermeasures"
Write-Host "7.  UncategorizedOS-Settings"
Write-Host "8.  Service-Auditing"
Write-Host "9.  OS-Updates"
Write-Host "10. Application-Updates"
Write-Host "11. Prohibited-Files"
Write-Host "12. Unwanted-Software"
Write-Host "13. Malware"
Write-Host "14. Application-Security-Settings"
Write-Host "15. Exit"
Write-Host "==============================="
$menuOptions = @(
    "Document the system"
    # Define functions for each option
function Document-System {
    Write-Host "`n--- Starting: Document the system ---`n"
}
    "Enable updates"
    function Enable-Updates {
    Write-Host "`n--- Starting: Enable updates ---`n"
}

    "User Auditing"
    function User-Auditing {
    # Loop through every local user account and prompt for authorization
    $localUsers = Get-LocalUser | Where-Object { $_.Name -ne "Administrator" -and $_.Name -ne "DefaultAccount" -and $_.Name -ne "Guest" }

    foreach ($user in $localUsers) {
        $prompt = "Is '$($user.Name)' an Authorized User? (Y/n): "
        $answer = Read-Host -Prompt $prompt

        if ($answer -eq "" -or $answer -match "^[Yy]$") {
            Write-Host "'$($user.Name)' kept."
            # Set password, require change at next logon, expire password normally, allow user to change password
            try {
                Set-LocalUser -Name $user.Name `
                    -Password (ConvertTo-SecureString $TempPassword -AsPlainText -Force) `
                    -PasswordNeverExpires:$PasswordNeverExpires `
                    -UserMustChange $true `
                    -UserCannotChangePassword:$UserCannotChangePassword
                Write-Host "Password for '$($user.Name)' set to temporary password, will require change at next logon, expires normally, and user can change password."
            } catch {
                Write-Host "Failed to set password for '$($user.Name)': $_"
            }
        } elseif ($answer -match "^[Nn]$") {
            try {
                Remove-LocalUser -Name $user.Name -ErrorAction Stop
                Write-Host "'$($user.Name)' has been deleted."
            } catch {
                Write-Host "Failed to delete '$($user.Name)': $_"
            }
        } else {
            Write-Host "Invalid input. '$($user.Name)' kept."
        }
    }
    Write-Host "`n--- Starting: User Auditing ---`n"
}
    
    # Administrator Auditing Function: Review and manage local Administrators group members
# Loop through every member of the local Administrators group and prompt for authorization
$adminGroup = [ADSI]"WinNT://$env:COMPUTERNAME/Administrators,group"
$members = @($adminGroup.psbase.Invoke("Members")) | ForEach-Object {
    $_.GetType().InvokeMember("Name", 'GetProperty', $null, $_, $null)
}

foreach ($member in $members) {
    $prompt = "Is '$member' an Authorized Administrator? (Y/n): "
    $answer = Read-Host -Prompt $prompt

    if ($answer -eq "" -or $answer -match "^[Yy]$") {
        Write-Host "'$member' kept in Administrators group."
    } elseif ($answer -match "^[Nn]$") {
        try {
            net localgroup Administrators "$member" /delete
            Write-Host "'$member' has been removed from Administrators group."
        } catch {
            Write-Host "Failed to remove '$member': $_"
        }
    } else {
        Write-Host "Invalid input. '$member' kept in Administrators group."
    }
}
    "Account Policies"
    # Account Policies Function: Set account lockout and password policies
    function Account-Policies {
    Write-Host "`n--- Starting: Account Policies ---`n"
    Write-Host "Setting maximum password age to $MaxPasswordAge days..."
    net accounts /maxpwage:$MaxPasswordAge
     Write-Host "Setting minimum password age to $MinPasswordAge days..."
    net accounts /minpwage:$MinPasswordAge
    Write-Host "Setting minimum password length to $MinPasswordLength characters..."
    net accounts /minpwlen:$MinPasswordLength
    Write-Host "Setting password history to remember $PasswordHistory passwords..."
    net accounts /uniquepw:$PasswordHistory
    Write-Host "Setting account lockout threshold to $LockoutThreshold invalid logon attempts..."
    net accounts /lockoutthreshold:$LockoutThreshold
    Write-Host "Setting account lockout duration to $LockoutDuration minutes..."
    net accounts /lockoutduration:$LockoutDuration
    Write-Host "Setting account lockout window to $LockoutWindow minutes..."
    net accounts /lockoutwindow:$LockoutWindow
}
    "Local Policies"
    function Local-Policies {
    Write-Host "`n--- Starting: Local Policies ---`n"
}
    "Defensive Countermeasures"
    function Defensive-Countermeasures {
    Write-Host "`n--- Starting: Defensive Countermeasures ---`n"
}
    "Uncategorized OS Settings"
    function UncategorizedOS-Settings {
    Write-Host "`n--- Starting: Uncategorized OS Settings ---`n"
}
    "Service Auditing"
    function Service-Auditing {
    Write-Host "`n--- Starting: Service Auditing ---`n"
}
    "OS Updates"
    function OS-Updates {
    Write-Host "`n--- Starting: OS Updates ---`n"
}
    "Application Updates"
    function Application-Updates {
    Write-Host "`n--- Starting: Application Updates ---`n"
}
    "Prohibited Files"
    function Prohibited-Files {
    Write-Host "`n--- Starting: Prohibited Files ---`n"
}
    "Unwanted Software"
    function Unwanted-Software {
    Write-Host "`n--- Starting: Unwanted Software ---`n"
}
    "Malware"
    function Malware {
    Write-Host "`n--- Starting: Malware ---`n"
}
    "Application Security Settings"
    function Application-Security-Settings {
    Write-Host "`n--- Starting: Application Security Settings ---`n"
}
# Menu loop
:menu do {
    Write-Host "`nSelect an option:`n"
    for ($i = 0; $i -lt $menuOptions.Count; $i++) {
        Write-Host "$($i + 1). $($menuOptions[$i])"
    }

    $selection = Read-Host "`nEnter the number of your choice"

    switch ($selection) {
        "1" { Document-System }
        "2" { Enable-Updates }
        "3" { User-Auditing }
        "4" { Account-Policies }
        "5" { Local-Policies }
        "6" { Defensive-Countermeasures }
        "7" { UncategorizedOS-Settings }
        "8" { Service-Auditing }
        "9" { OS-Updates }
        "10" { Application-Updates }
        "11" { Prohibited-Files }
        "12" { Unwanted-Software }
        "13" { Malware }
        "14" { Application-Security-Settings }
        "15" { Write-Host "`nExiting..."; break menu }
        default { Write-Host "`nInvalid selection. Please try again." }
    }
} while ($true)
    "Exit" # This exit option is handled in the menu loop
)
# Display the computer's hostname
Write-Host "Computer Name: $env:COMPUTERNAME"

# Display the Windows version
Write-Host "Windows Version:"
Get-ComputerInfo | Select-Object -Property WindowsProductName, WindowsVersion, OsHardwareAbstractionLayer
Write-Host "==============================="
