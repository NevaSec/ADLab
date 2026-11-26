#Requires -RunAsAdministrator

$Config = @{
    DomainName       = "NEVASEC"
    DomainFQDN       = "NEVASEC.LOCAL"
    DomainAdminUser  = "Administrateur"
    DomainAdminPwd   = "R00tR00t"
    HostName         = "SRV01"
    DCStaticIPSuffix = ".250"
    LocalAdminUser   = "srvadmin"
    LocalAdminPwd    = "UwB1AHAAZQByAC0AUABhAHMAcwB3AG8AcgBkAC0ANAAtAEEAZABtAGkAbgA="
    TaskUser          = "NEVASEC\mlaurens"
    TaskPwd           = "IQAwAE4AZQB2AGEAZwByAHUAcAAwACEA"
    RdpTarget        = "TERMSRV/SQL01"
    RdpCredUser      = "NEVASEC\hdesk"
    RdpCredPwd       = "SABkACEANwBrAFAAMgBtAFgAegA5AFEAdwAkAEwAcgA="
    CACommonName     = "NEVASEC-SRV01-CA"
}

function ConvertFrom-B64 {
    param([string]$s)
    [System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String($s))
}

function Set-Wallpaper {
    try {
        $dir = "C:\ProgramData\NevaSec"
        $img = "$dir\nevasec.png"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/NevaSec/ADLab/raw/main/assets/nevasec.png" -OutFile $img

        $set = {
            param($base)
            $k = "$base\Control Panel\Desktop"
            if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
            Set-ItemProperty -Path $k -Name WallPaper      -Value $img
            Set-ItemProperty -Path $k -Name WallpaperStyle -Value "6"
            Set-ItemProperty -Path $k -Name TileWallpaper  -Value "0"
        }

        Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.Name -match 'S-1-5-21-.+\d$' -and $_.Name -notmatch '_Classes$' } | ForEach-Object { & $set "Registry::$($_.Name)" }
        
        reg load "HKU\NevaSecDef" "C:\Users\Default\NTUSER.DAT" > $null 2>&1
        & $set "Registry::HKEY_USERS\NevaSecDef"
        [gc]::Collect(); Start-Sleep -Milliseconds 500
        reg unload "HKU\NevaSecDef" > $null 2>&1

        Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public class Wp { [DllImport("user32.dll",CharSet=CharSet.Auto)] public static extern int SystemParametersInfo(int a,int u,string p,int f); }' -ErrorAction SilentlyContinue
        [Wp]::SystemParametersInfo(20,0,$img,3) | Out-Null

        $lock = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization"
        if (-not (Test-Path $lock)) { New-Item -Path $lock -Force | Out-Null }
        Set-ItemProperty -Path $lock -Name LockScreenImage -Value $img
    }
    catch {
        Write-Host "[AVERTISSEMENT] Configuration du fond d'ecran ignoree: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

function New-CertTemplate {
    param(
        [string]$DisplayName = "VPNCert",
        [string]$SourceTemplateCN = "User",
        [int]$NameFlag = 1,
        [string]$FullControlGroup = ""
    )

    $ConfigNC = (Get-ADRootDSE).configurationNamingContext
    $TemplatePath = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigNC"
    $TemplateCN = $DisplayName.Replace(' ','')
    $TemplateObj = Get-ADObject -SearchBase $TemplatePath -Filter "cn -eq '$TemplateCN'" -ErrorAction SilentlyContinue

    if (-not $TemplateObj) {
        $Source = Get-ADObject -SearchBase $TemplatePath -Filter "cn -eq '$SourceTemplateCN'" -Properties *
        if (-not $Source) {
            throw "Template source introuvable: $SourceTemplateCN"
        }

        $OIDPath = "CN=OID,CN=Public Key Services,CN=Services,$ConfigNC"
        $ExistingOIDs = Get-ADObject -SearchBase $OIDPath -Filter "objectClass -eq 'msPKI-Enterprise-Oid'" -Properties msPKI-Cert-Template-OID | Select-Object -First 1
        if ($ExistingOIDs) {
            $ForestOID = ($ExistingOIDs.'msPKI-Cert-Template-OID') -replace '\.\d+\.\d+$', ''
        }
        else {
            $ForestOID = "1.3.6.1.4.1.311.21.8"
        }

        $Part1 = Get-Random -Minimum 10000000 -Maximum 99999999
        $Part2 = Get-Random -Minimum 10000000 -Maximum 99999999
        $NewOID = "$ForestOID.$Part1.$Part2"
        $OIDName = $TemplateCN + "-" + (Get-Random -Minimum 10000 -Maximum 99999)

        New-ADObject -Path $OIDPath -Name $OIDName -Type "msPKI-Enterprise-Oid" -OtherAttributes @{
            'displayName' = $DisplayName
            'flags' = [System.Int32]1
            'msPKI-Cert-Template-OID' = $NewOID
        }

        $pKIExpirationPeriod = [byte[]]$Source.pKIExpirationPeriod
        $pKIOverlapPeriod = [byte[]]$Source.pKIOverlapPeriod
        $pKIKeyUsage = [byte[]]$Source.pKIKeyUsage

        $TemplateAttrs = @{
            'displayName' = $DisplayName
            'msPKI-Cert-Template-OID' = $NewOID
            'flags' = [System.Int32]131649
            'revision' = [System.Int32]100
            'msPKI-Template-Schema-Version' = [System.Int32]2
            'msPKI-Template-Minor-Revision' = [System.Int32]1
            'msPKI-RA-Signature' = [System.Int32]0
            'pKIMaxIssuingDepth' = [System.Int32]0
            'pKIDefaultKeySpec' = [System.Int32]1
            'msPKI-Enrollment-Flag' = [System.Int32]0
            'msPKI-Private-Key-Flag' = [System.Int32]16842752
            'msPKI-Minimal-Key-Size' = [System.Int32]2048
            'msPKI-Certificate-Name-Flag' = [System.Int32]$NameFlag
            'pKIExtendedKeyUsage' = @('1.3.6.1.5.5.7.3.2')
            'msPKI-Certificate-Application-Policy' = @('1.3.6.1.5.5.7.3.2')
            'pKICriticalExtensions' = @('2.5.29.15')
            'pKIDefaultCSPs' = @('1,Microsoft RSA SChannel Cryptographic Provider')
            'pKIExpirationPeriod' = $pKIExpirationPeriod
            'pKIOverlapPeriod' = $pKIOverlapPeriod
            'pKIKeyUsage' = $pKIKeyUsage
        }

        New-ADObject -Path $TemplatePath -Name $TemplateCN -Type pKICertificateTemplate -OtherAttributes $TemplateAttrs
        Start-Sleep -Seconds 2
        $TemplateObj = Get-ADObject -SearchBase $TemplatePath -Filter "cn -eq '$TemplateCN'"
    }

    if (-not $TemplateObj) {
        throw "Le template $TemplateCN n'a pas ete cree"
    }

    $DomainUsersSID = (Get-ADGroup -Identity "$((Get-ADDomain).DomainSID.Value)-513").SID
    $acl = Get-Acl "AD:$($TemplateObj.DistinguishedName)"
    $EnrollGUID = [GUID]"0e10c968-78fb-11d2-90d4-00c04f79dc55"
    $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($DomainUsersSID, "ExtendedRight", "Allow", $EnrollGUID)))
    $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($DomainUsersSID, "GenericRead", "Allow")))

    if ($FullControlGroup) {
        $CtrlSID = (Get-ADGroup -Identity $FullControlGroup).SID
        $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($CtrlSID, "GenericAll", "Allow")))
    }
    Set-Acl "AD:$($TemplateObj.DistinguishedName)" $acl

    $EnrollmentPath = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$ConfigNC"
    $CAs = Get-ADObject -SearchBase $EnrollmentPath -SearchScope OneLevel -Filter * -Properties certificateTemplates
    foreach ($CA in $CAs) {
        if ($CA.certificateTemplates -notcontains $TemplateCN) {
            Set-ADObject -Identity $CA.DistinguishedName -Add @{certificateTemplates=$TemplateCN}
        }
    }
}

function Install-LabCertificateServices {
    Import-Module ServerManager
    Install-WindowsFeature -Name ADCS-Cert-Authority,ADCS-Web-Enrollment,RSAT-AD-PowerShell -IncludeManagementTools -WarningAction SilentlyContinue | Out-Null
    Import-Module ADCSDeployment
    Import-Module ActiveDirectory

    $caRegistryPath = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$($Config.CACommonName)"
    if (-not (Test-Path $caRegistryPath)) {
        Install-AdcsCertificationAuthority -CAType EnterpriseRootCa -CACommonName $Config.CACommonName -CryptoProviderName "RSA#Microsoft Software Key Storage Provider" -KeyLength 2048 -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 99 -Force | Out-Null
    }

    Import-Module WebAdministration
    $webEnrollment = Get-WebApplication -Site "Default Web Site" -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq '/CertSrv' }
    if (-not $webEnrollment) {
        Install-AdcsWebEnrollment -Force | Out-Null
    }

    New-CertTemplate -DisplayName "VPNCert" -SourceTemplateCN "User"
    New-CertTemplate -DisplayName "HelpdeskWorkstation" -SourceTemplateCN "User" -NameFlag 0 -FullControlGroup "Helpdesk"
}

function Grant-CAManageRights {
    Import-Module ActiveDirectory
    $caRegistryPath = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$($Config.CACommonName)"
    $securityBytes = [byte[]](Get-ItemProperty -Path $caRegistryPath -Name Security -ErrorAction Stop).Security
    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($securityBytes, 0)
    $svcCertSid = (Get-ADUser -Identity "svc-cert").SID
    $ManageCAAccessMask = 1

    $hasManageCA = $descriptor.DiscretionaryAcl | Where-Object {
        $_ -is [System.Security.AccessControl.CommonAce] -and
        $_.AceQualifier -eq [System.Security.AccessControl.AceQualifier]::AccessAllowed -and
        $_.SecurityIdentifier -eq $svcCertSid -and
        ($_.AccessMask -band $ManageCAAccessMask) -eq $ManageCAAccessMask
    }

    if (-not $hasManageCA) {
        $ace = [System.Security.AccessControl.CommonAce]::new(
            [System.Security.AccessControl.AceFlags]::None,
            [System.Security.AccessControl.AceQualifier]::AccessAllowed,
            $ManageCAAccessMask,
            $svcCertSid,
            $false,
            $null
        )
        $descriptor.DiscretionaryAcl.InsertAce($descriptor.DiscretionaryAcl.Count, $ace)
        $newSecurityBytes = New-Object byte[] $descriptor.BinaryLength
        $descriptor.GetBinaryForm($newSecurityBytes, 0)
        Set-ItemProperty -Path $caRegistryPath -Name Security -Value $newSecurityBytes
        Restart-Service CertSvc -Force
    }
}

function Set-LabDirectoryAcl {
    param(
        [string]$Path,
        [array]$Rules
    )

    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($rule in $Rules) {
        $accessRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $rule.Identity,
            $rule.Rights,
            $inheritance,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($accessRule)
    }
    Set-Acl -Path $Path -AclObject $acl
}

function Install-LabFileShares {
    Import-Module ActiveDirectory
    $shareRoot = "C:\Shares"
    $communRoot = "$shareRoot\Commun"
    $deploymentRoot = "$shareRoot\DeploymentShare"
    $directories = @(
        "$communRoot\Projets",
        "$communRoot\Procedures",
        "$communRoot\Archives",
        "$deploymentRoot\Scripts",
        "$deploymentRoot\Configs",
        "$deploymentRoot\Packages"
    )
    foreach ($directory in $directories) {
        New-Item -Path $directory -ItemType Directory -Force | Out-Null
    }

    Set-Content -Path "$communRoot\Projets\Planning.txt" -Value "Planning des projets internes : mise a jour mensuelle." -Encoding UTF8
    Set-Content -Path "$communRoot\Procedures\Accueil.txt" -Value "Documents communs et procedures internes." -Encoding UTF8
    Set-Content -Path "$communRoot\Archives\Inventaire.txt" -Value "Archive de l'inventaire materiel." -Encoding UTF8
    Set-Content -Path "$deploymentRoot\Configs\pki.ini" -Value "[pki]`r`nserver=SRV01`r`nca=$($Config.CACommonName)" -Encoding UTF8
    Set-Content -Path "$deploymentRoot\Packages\README.txt" -Value "Packages utilises par les scripts de deploiement." -Encoding UTF8

    $certificateScript = @'
$serviceUser = 'NEVASEC\svc-cert'
$servicePassword = ConvertTo-SecureString 'Pki@C3rt-2027!' -AsPlainText -Force
$credential = New-Object System.Management.Automation.PSCredential($serviceUser, $servicePassword)
certreq.exe -submit -config 'SRV01\NEVASEC-SRV01-CA' -attrib 'CertificateTemplate:VPNCert' request.req
'@
    Set-Content -Path "$deploymentRoot\Scripts\Deploy-Certificate.ps1" -Value $certificateScript -Encoding UTF8

    $systemSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $adminsSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $domainSid = (Get-ADDomain).DomainSID
    $domainUsersSid = New-Object System.Security.Principal.SecurityIdentifier("$($domainSid.Value)-513")
    $itSid = (Get-ADGroup -Identity "IT").SID
    $serviceAccountsSid = (Get-ADGroup -Identity "Comptes-Service").SID

    Set-LabDirectoryAcl -Path $communRoot -Rules @(
        @{ Identity = $systemSid; Rights = [System.Security.AccessControl.FileSystemRights]::FullControl }
        @{ Identity = $adminsSid; Rights = [System.Security.AccessControl.FileSystemRights]::FullControl }
        @{ Identity = $domainUsersSid; Rights = [System.Security.AccessControl.FileSystemRights]::Modify }
    )
    Set-LabDirectoryAcl -Path $deploymentRoot -Rules @(
        @{ Identity = $systemSid; Rights = [System.Security.AccessControl.FileSystemRights]::FullControl }
        @{ Identity = $adminsSid; Rights = [System.Security.AccessControl.FileSystemRights]::FullControl }
        @{ Identity = $itSid; Rights = [System.Security.AccessControl.FileSystemRights]::Modify }
        @{ Identity = $serviceAccountsSid; Rights = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute }
    )

    $adminsName = $adminsSid.Translate([System.Security.Principal.NTAccount]).Value
    $domainUsersName = $domainUsersSid.Translate([System.Security.Principal.NTAccount]).Value
    $itName = $itSid.Translate([System.Security.Principal.NTAccount]).Value
    $serviceAccountsName = $serviceAccountsSid.Translate([System.Security.Principal.NTAccount]).Value

    if (-not (Get-SmbShare -Name "Commun" -ErrorAction SilentlyContinue)) {
        New-SmbShare -Name "Commun" -Path $communRoot -FullAccess $adminsName -ChangeAccess $domainUsersName | Out-Null
    }
    if (-not (Get-SmbShare -Name "DeploymentShare" -ErrorAction SilentlyContinue)) {
        New-SmbShare -Name "DeploymentShare" -Path $deploymentRoot -FullAccess $adminsName -ChangeAccess $itName -ReadAccess $serviceAccountsName | Out-Null
    }
}

function Invoke-LabSetup {

    $labNames = @('DC01','SRV01','PC01')
    if ($labNames -contains $env:COMPUTERNAME -and $env:COMPUTERNAME -ne $Config.HostName) {
        Write-Host "[ERREUR] Cette machine s'appelle '$env:COMPUTERNAME' mais vous avez lance le script de $($Config.HostName). Mauvais choix, aucune action effectuee." -ForegroundColor Red
        return
    }

    if ($env:COMPUTERNAME -ne $Config.HostName) {
        Write-Host "`n[ETAPE 1/3] Changement des parametres IP et du nom, puis redemarrage..." -ForegroundColor Cyan

        try {
            Write-Host "Desactivation de Windows Update..." -ForegroundColor Yellow
            Stop-Service wuauserv -Force -ErrorAction SilentlyContinue
            Set-Service wuauserv -StartupType Disabled
            Stop-Service bits -Force -ErrorAction SilentlyContinue
            Set-Service bits -StartupType Disabled
            Stop-Service dosvc -Force -ErrorAction SilentlyContinue
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\dosvc" -Name "Start" -Value 4
            takeown /f "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" /a /r > $null 2>&1
            icacls "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" /grant administrators:F /t > $null 2>&1
            New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Force | Out-Null
            Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Name NoAutoUpdate -Value 1

            $NetAdapter = Get-CimInstance -Class Win32_NetworkAdapter -Property NetConnectionID,NetConnectionStatus | Where-Object { $_.NetConnectionStatus -eq 2 } | Select-Object -Property NetConnectionID -ExpandProperty NetConnectionID
            $IPAddress = Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias $NetAdapter | Select-Object -ExpandProperty IPAddress
            $IPByte = $IPAddress.Split(".")
            $DNS = ($IPByte[0] + "." + $IPByte[1] + "." + $IPByte[2] + $Config.DCStaticIPSuffix)

            Write-Host "Configuration DNS: $DNS" -ForegroundColor Green
            Set-DnsClientServerAddress -InterfaceAlias $NetAdapter -ServerAddresses ("$DNS","1.1.1.1")
            Disable-NetAdapterPowerManagement -Name "$NetAdapter"
            netsh interface ipv6 set dnsservers "$NetAdapter" dhcp

            Write-Host "Enregistrement de la credential RDP (profil admin local)..." -ForegroundColor Yellow
            $rdpCredPwd = ConvertFrom-B64 $Config.RdpCredPwd
            cmdkey /generic:$($Config.RdpTarget) /user:$($Config.RdpCredUser) /pass:$rdpCredPwd | Out-Null

            Write-Host "Desactivation ouverture auto Server Manager et verrouillage auto..." -ForegroundColor Yellow
            reg add "HKLM\SOFTWARE\Microsoft\ServerManager" /v DoNotOpenServerManagerAtLogon /t REG_DWORD /d 1 /f > $null
            reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v InactivityTimeoutSecs /t REG_DWORD /d 0 /f > $null
            Write-Host "Configuration du fond d'ecran..." -ForegroundColor Yellow
            Set-Wallpaper

            Write-Host "Renommage de la machine en $($Config.HostName)..." -ForegroundColor Green
            Rename-Computer -NewName $Config.HostName -Restart
        }
        catch {
            Write-Error "Erreur lors de la configuration initiale: $($_.Exception.Message)"
            Read-Host "Appuyez sur Entree pour quitter"
            exit 1
        }
    }
    elseif ($env:COMPUTERNAME -eq $Config.HostName -and $env:USERDNSDOMAIN -ne $Config.DomainFQDN) {
        Write-Host "`n[ETAPE 2/3] Ajout au domaine et redemarrage..." -ForegroundColor Cyan

        try {
            Set-NetFirewallProfile -Profile Domain, Public, Private -Enabled False | Out-Null

            $password = $Config.DomainAdminPwd | ConvertTo-SecureString -asPlainText -Force
            $username = "$($Config.DomainName)\$($Config.DomainAdminUser)"
            $credential = New-Object System.Management.Automation.PSCredential($username, $password)

            Write-Host "Test de connectivite au domaine $($Config.DomainFQDN)..." -ForegroundColor Yellow
            if (Test-Connection -ComputerName $Config.DomainFQDN -Count 5 -Quiet) {
                Write-Host "Domaine accessible, jonction en cours..." -ForegroundColor Green
                Add-Computer -DomainName $Config.DomainName -Credential $credential -ErrorAction Stop | Out-Null
                Start-Sleep 5
                Restart-Computer
            }
            else {
                Write-Error "Impossible de joindre le domaine $($Config.DomainFQDN)"
                Write-Host "`nVerifications a effectuer:" -ForegroundColor Yellow
                Write-Host "  1. DC01 est-il demarre ?" -ForegroundColor Yellow
                Write-Host "  2. Le DNS pointe-t-il vers DC01 ? (Get-DnsClientServerAddress)" -ForegroundColor Yellow
                Write-Host "  3. Pouvez-vous pinger DC01 ?" -ForegroundColor Yellow
                Read-Host "`nAppuyez sur Entree pour quitter"
                exit 1
            }
        }
        catch {
            Write-Error "Erreur lors de la jonction au domaine: $($_.Exception.Message)"
            Write-Host "`nAssurez-vous que:" -ForegroundColor Yellow
            Write-Host "  - DC01 a termine son installation complete (3 executions)" -ForegroundColor Yellow
            Write-Host "  - Le DNS est correctement configure" -ForegroundColor Yellow
            Write-Host "  - Les credentials du domaine sont corrects" -ForegroundColor Yellow
            Read-Host "`nAppuyez sur Entree pour quitter"
            exit 1
        }
    }
    else {
        Write-Host "`n[ETAPE 3/3] Configuration finale..." -ForegroundColor Cyan

        try {
            $rdpGroup   = (Get-LocalGroup -SID 'S-1-5-32-555').Name
            $adminGroup = (Get-LocalGroup -SID 'S-1-5-32-544').Name
            $domainSid    = (New-Object System.Security.Principal.NTAccount("$env:USERDOMAIN\krbtgt")).Translate([System.Security.Principal.SecurityIdentifier]).AccountDomainSid.Value
            $domainAdmins = "$domainSid-512"

            $setupMarker = "C:\ProgramData\NevaSec\SRV01-Setup.complete"
            if (Test-Path $setupMarker) {
                Write-Host "[INFO] $($Config.HostName) est deja entierement configure. Rien a faire." -ForegroundColor Green
                return
            }

            $mySids = [System.Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { $_.Value }
            if ($mySids -notcontains "$domainSid-512") {
                Write-Host "[ERREUR] Cette etape doit etre lancee en tant qu'Administrateur du domaine. Reconnectez-vous avec ce compte." -ForegroundColor Red
                return
            }

            $task = ConvertFrom-B64 "LwBjACAAcABvAHcAZQByAHMAaABlAGwAbAAgAE4AZQB3AC0AUABTAEQAcgBpAHYAZQAgAC0ATgBhAG0AZQAgACIAUwBRAEwAUwBoAGEAcgBlACIAIAAtAFAAUwBQAHIAbwB2AGkAZABlAHIAIAAiAEYAaQBsAGUAUwB5AHMAdABlAG0AIgAgAC0AUgBvAG8AdAAgACIAXABcAFMAUQBMADAAMQBcAFMAaABhAHIAZQAiAA=="
            $taskName = "SQLshare"
            $botUser = $Config.TaskUser
            $botPassword = ConvertFrom-B64 $Config.TaskPwd

            $action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "$task"
            $triggerStartup = New-ScheduledTaskTrigger -AtStartup
            $triggerStartup.Delay = 'PT1M'
            $triggerRepeat  = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 2)
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RunOnlyIfNetworkAvailable -DontStopOnIdleEnd

            $taskExists = Get-ScheduledTask | Where-Object {$_.TaskName -like $taskName}
            if ($taskExists) {
                Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
            }
            Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $triggerStartup,$triggerRepeat -User $botUser -Password $botPassword -Settings $settings | Out-Null

            Write-Host "Creation de l'utilisateur local $($Config.LocalAdminUser)..." -ForegroundColor Yellow
            New-LocalUser -Name $Config.LocalAdminUser -Password (ConvertTo-SecureString (ConvertFrom-B64 $Config.LocalAdminPwd) -AsPlainText -Force) -ErrorAction SilentlyContinue

            Write-Host "Ajout des groupes du domaine aux administrateurs locaux..." -ForegroundColor Yellow
            Add-LocalGroupMember -Group $rdpGroup   -Member $domainAdmins -ErrorAction SilentlyContinue
            Add-LocalGroupMember -Group $rdpGroup   -Member 'NEVASEC\IT' -ErrorAction SilentlyContinue
            Add-LocalGroupMember -Group $adminGroup -Member 'NEVASEC\IT' -ErrorAction SilentlyContinue

            Write-Host "Configuration de la delegation sur l'objet ordinateur $($Config.HostName)..." -ForegroundColor Yellow
            $searcher = New-Object DirectoryServices.DirectorySearcher
            $searcher.Filter = "(sAMAccountName=$($Config.HostName)`$)"
            $de = $searcher.FindOne().GetDirectoryEntry()
            $de.Properties["userAccountControl"].Value = $de.Properties["userAccountControl"].Value -bor 0x80000
            $de.CommitChanges()

            Write-Host "Installation et configuration ADCS..." -ForegroundColor Yellow
            Install-LabCertificateServices
            Grant-CAManageRights

            Write-Host "Creation des partages Commun et DeploymentShare..." -ForegroundColor Yellow
            Install-LabFileShares

            New-Item -Path $setupMarker -ItemType File -Force | Out-Null

            Write-Host "`n[SUCCES] Configuration de $($Config.HostName) terminee !" -ForegroundColor Green
        }
        catch {
            Write-Error "Erreur lors de la configuration finale: $($_.Exception.Message)"
            Read-Host "Appuyez sur Entree pour quitter"
            exit 1
        }
    }
}
