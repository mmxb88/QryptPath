# Native WinForms assistant for the explicit first-run laboratory preparation.
# No service registration, launch, accounts, rights changes or credential logging.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'QryptPath-LabSetup.psm1') -ErrorAction Stop
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

function New-QryptPathLabSetupWindow {
    [CmdletBinding()]
    param()
    if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { throw 'STA PowerShell required' }
    $form=[Windows.Forms.Form]::new()
    $form.Text='QryptPath MSP | Préparation du laboratoire'
    $form.ClientSize=[Drawing.Size]::new(750,520)
    $form.StartPosition='CenterScreen'
    $form.FormBorderStyle='FixedDialog'
    $form.MaximizeBox=$false
    $form.AutoScaleMode='Font'
    $form.Font=[Drawing.Font]::new('Segoe UI',10)
    $fields=@{}
    $labels=@(
        @('Root','Dossier vérifié et protégé'),
        @('OwnerSid','SID du compte de service'),
        @('ClientSid','SID du compte client'),
        @('AdminPassword','Mot de passe applicatif admin'),
        @('AnalystPassword','Mot de passe applicatif analyste')
    )
    $y=80
    foreach ($pair in $labels) {
        $label=[Windows.Forms.Label]::new()
        $label.Text=$pair[1];$label.Location=[Drawing.Point]::new(20,$y+3);$label.Size=[Drawing.Size]::new(265,30)
        $form.Controls.Add($label)
        $input=[Windows.Forms.TextBox]::new()
        $input.Location=[Drawing.Point]::new(295,$y);$input.Size=[Drawing.Size]::new(425,30)
        $input.MaxLength=160
        if ($pair[0].EndsWith('Password')) { $input.UseSystemPasswordChar=$true;$input.MaxLength=128 }
        $form.Controls.Add($input);$fields[$pair[0]]=$input
        $y+=43
    }
    $header=[Windows.Forms.Label]::new()
    $header.Location=[Drawing.Point]::new(20,15);$header.Size=[Drawing.Size]::new(710,60)
    $header.Text='Laboratoire synthétique uniquement. Vérifier le paquet et les ACL, créer les deux comptes Windows distincts au préalable. Aucun service ne sera démarré.'
    $form.Controls.Add($header)
    $consent=[Windows.Forms.CheckBox]::new()
    $consent.Location=[Drawing.Point]::new(20,300);$consent.Size=[Drawing.Size]::new(710,44)
    $consent.Text='Je confirme le laboratoire isolé, le dossier authentifié et protégé, et les données fictives.'
    $form.Controls.Add($consent)
    $prepare=[Windows.Forms.Button]::new()
    $prepare.Text='Préparer le stockage';$prepare.Location=[Drawing.Point]::new(20,355);$prepare.Size=[Drawing.Size]::new(215,38);$prepare.Enabled=$false
    $form.Controls.Add($prepare)
    $status=[Windows.Forms.TextBox]::new()
    $status.Location=[Drawing.Point]::new(20,408);$status.Size=[Drawing.Size]::new(710,95)
    $status.Multiline=$true;$status.ReadOnly=$true;$status.ScrollBars='Vertical'
    $status.Text='En attente de confirmation. Aucun changement effectué.'
    $form.Controls.Add($status)
    $state=[pscustomobject]@{Attempted=$false;Result=$null}
    $command=Get-Command Initialize-QryptPathLabStorage -ErrorAction Stop
    $consent.Add_CheckedChanged({
        $prepare.Enabled=$consent.Checked -and -not $state.Attempted
    }.GetNewClosure())
    $prepare.Add_Click({
        if ($state.Attempted -or -not $consent.Checked) { return }
        $state.Attempted=$true;$prepare.Enabled=$false;$consent.Enabled=$false
        $a=$null;$b=$null
        try {
            $a=ConvertTo-SecureString -String $fields.AdminPassword.Text -AsPlainText -Force -ErrorAction Stop
            $b=ConvertTo-SecureString -String $fields.AnalystPassword.Text -AsPlainText -Force -ErrorAction Stop
            $fields.AdminPassword.Clear();$fields.AnalystPassword.Clear()
            $state.Result=& $command -Root $fields.Root.Text -OwnerSid $fields.OwnerSid.Text -ClientSid $fields.ClientSid.Text -AdminPassword $a -AnalystPassword $b -AuthorizeSynthetic -ErrorAction Stop
            $status.Text="Stockage préparé. Service : $($state.Result.Name)" + [Environment]::NewLine + "Canal : $($state.Result.Pipe)" + [Environment]::NewLine + 'Enregistrement et démarrage restent manuels.'
        } catch {
            $state.Result=$null
            $status.Text='Préparation refusée ou interrompue. Vérifiez le dossier isolé et les éventuels fichiers partiels. Aucun nouvel essai automatique.'
        } finally {
            $fields.AdminPassword.Clear();$fields.AnalystPassword.Clear()
            if ($null -ne $a) { $a.Dispose() };if ($null -ne $b) { $b.Dispose() }
            foreach ($input in $fields.Values) { $input.Enabled=$false }
        }
    }.GetNewClosure())
    $form.Add_FormClosed({
        $fields.AdminPassword.Clear();$fields.AnalystPassword.Clear()
    }.GetNewClosure())
    [pscustomobject]@{Form=$form;Fields=$fields;Consent=$consent;Prepare=$prepare;Status=$status;State=$state}
}
function Show-QryptPathLabSetupWindow {
    [CmdletBinding()]
    param()
    $window=New-QryptPathLabSetupWindow
    try { [void]$window.Form.ShowDialog() }
    finally { $window.Form.Dispose() }
}
Export-ModuleMember -Function New-QryptPathLabSetupWindow,Show-QryptPathLabSetupWindow
