# Native laboratory service control window. Explicit actions only.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'QryptPath-LabService.psm1') -ErrorAction Stop
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

function New-QryptPathLabServiceWindow {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Plan)
    if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { throw 'STA PowerShell required' }
    $Plan=Get-QryptPathLabPlan -Root $Plan.Root -Name $Plan.Name -Pipe $Plan.Pipe -OwnerSid $Plan.OwnerSid -ClientSid $Plan.ClientSid
    $form=[Windows.Forms.Form]::new()
    $form.Text='QryptPath MSP | Gestion du service'
    $form.ClientSize=[Drawing.Size]::new(730,410)
    $form.StartPosition='CenterScreen'
    $form.Font=[Drawing.Font]::new('Segoe UI',10)
    $label=[Windows.Forms.Label]::new()
    $label.Location=[Drawing.Point]::new(16,16);$label.Size=[Drawing.Size]::new(695,100)
    $label.Text="Laboratoire synthétique uniquement. Comptes et droits préconfigurés." + [Environment]::NewLine + $Plan.Name + [Environment]::NewLine + $Plan.Root
    $form.Controls.Add($label)
    $password=[Windows.Forms.TextBox]::new()
    $password.Location=[Drawing.Point]::new(16,120);$password.Size=[Drawing.Size]::new(695,28)
    $password.UseSystemPasswordChar=$true;$password.MaxLength=128
    $form.Controls.Add($password)
    $hint=[Windows.Forms.Label]::new()
    $hint.Location=[Drawing.Point]::new(16,150);$hint.Size=[Drawing.Size]::new(695,25)
    $hint.Text='Mot de passe du compte Windows de service (enregistrement uniquement).'
    $form.Controls.Add($hint)
    $choice=[Windows.Forms.CheckBox]::new()
    $choice.Location=[Drawing.Point]::new(16,184);$choice.Size=[Drawing.Size]::new(695,36)
    $choice.Text='Je confirme la prochaine action sur ce service de laboratoire précis.'
    $form.Controls.Add($choice)
    $buttons=@{}
    $x=16
    foreach ($entry in @(@('Register','Enregistrer'),@('Start','Démarrer'),@('Stop','Arrêter'),@('Remove','Retirer'),@('Refresh','Actualiser'))) {
        $button=[Windows.Forms.Button]::new()
        $button.Text=$entry[1];$button.Location=[Drawing.Point]::new($x,230);$button.Size=[Drawing.Size]::new(135,35)
        $form.Controls.Add($button);$buttons[$entry[0]]=$button;$x+=139
    }
    $status=[Windows.Forms.TextBox]::new()
    $status.Location=[Drawing.Point]::new(16,282);$status.Size=[Drawing.Size]::new(695,110)
    $status.Multiline=$true;$status.ReadOnly=$true;$form.Controls.Add($status)
    $state=[pscustomobject]@{Current='Unknown';Busy=$false;Uncertain=$false}
    $get=Get-Command Get-QryptPathLabStatus
    $register=Get-Command Register-QryptPathLab
    $running=Get-Command Set-QryptPathLabRunning
    $remove=Get-Command Unregister-QryptPathLab
    $sync={
        $allowed=$choice.Checked -and -not $state.Busy -and -not $state.Uncertain
        $buttons.Register.Enabled=$allowed -and $state.Current -eq 'NotRegistered'
        $buttons.Start.Enabled=$allowed -and $state.Current -eq 'Stopped'
        $buttons.Stop.Enabled=$allowed -and $state.Current -eq 'Running'
        $buttons.Remove.Enabled=$allowed -and $state.Current -eq 'Stopped'
        $buttons.Refresh.Enabled=-not $state.Busy
        $password.Enabled=-not $state.Busy -and -not $state.Uncertain -and $state.Current -eq 'NotRegistered'
        $choice.Enabled=-not $state.Busy -and -not $state.Uncertain
    }.GetNewClosure()
    $refresh={
        try {
            $state.Current=& $get -Plan $Plan -ErrorAction Stop
            $status.Text='État vérifié : '+$state.Current
        } catch {
            $state.Current='Unknown';$state.Uncertain=$true
            $status.Text='Identité ou état non confirmé. Actions bloquées ; examiner manuellement.'
        }
        & $sync
    }.GetNewClosure()
    $choice.Add_CheckedChanged({ & $sync }.GetNewClosure())
    $buttons.Refresh.Add_Click({ $choice.Checked=$false;$password.Clear();& $refresh }.GetNewClosure())
    foreach ($action in @('Register','Start','Stop','Remove')) {
        $currentAction=$action
        $buttons[$action].Add_Click({
            if (-not $choice.Checked -or $state.Busy -or $state.Uncertain -or -not $buttons[$currentAction].Enabled) { return }
            $state.Busy=$true;$choice.Checked=$false;& $sync
            $secure=$null
            try {
                switch ($currentAction) {
                    'Register' {
                        $local=Get-LocalUser -SID $Plan.OwnerSid -ErrorAction Stop
                        $secure=ConvertTo-SecureString -String $password.Text -AsPlainText -Force -ErrorAction Stop
                        $password.Clear()
                        $credential=[PSCredential]::new($env:COMPUTERNAME+'\'+$local.Name,$secure)
                        & $register -Plan $Plan -Credential $credential -AuthorizeSynthetic -ErrorAction Stop
                    }
                    'Remove' { & $remove -Plan $Plan -AuthorizeSynthetic -ErrorAction Stop }
                    default { & $running -Plan $Plan -Action $currentAction -AuthorizeSynthetic -ErrorAction Stop | Out-Null }
                }
                & $refresh
            } catch {
                $state.Uncertain=$true;$state.Current='Unknown'
                $status.Text='Action refusée ou résultat incertain. Ne pas répéter automatiquement. Vérifier le service et les données.'
            } finally {
                $password.Clear();if ($null -ne $secure) { $secure.Dispose() }
                $state.Busy=$false;& $sync
            }
        }.GetNewClosure())
    }
    $form.Add_FormClosed({$password.Clear()}.GetNewClosure())
    & $refresh
    [pscustomobject]@{Form=$form;Password=$password;Consent=$choice;Buttons=$buttons;Status=$status;State=$state}
}

function Show-QryptPathLabServiceWindow {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Plan)
    $window=New-QryptPathLabServiceWindow -Plan $Plan
    try { [void]$window.Form.ShowDialog() } finally { $window.Form.Dispose() }
}
Export-ModuleMember -Function New-QryptPathLabServiceWindow,Show-QryptPathLabServiceWindow
