# R9 Windows native export-dialog lab

Runs against an exact fresh copy of the R8 Windows stage, isolated from installed
applications and existing data. The executable uses its sibling packaged
interpreter; PATH contains only Windows directories for the native run.

The driver identifies the exact executable it starts, filters all UI Automation
queries to that PID, and follows native owner handles for that PID's dialogs.
It normalizes French curly/straight apostrophes. Buttons use Microsoft’s
[documented BM_CLICK](https://learn.microsoft.com/windows/win32/controls/bm-click)
only on a verified native matching handle of a visible button in the test
process, or fall back to the scoped accessibility invocation if necessary.
The filename edit is set via ValuePattern. No simulated keyboard to the desktop,
no arbitrary coordinate click, no unrelated window interaction.

## Reproduce

1. Verify the R8 build assets and every SHA-256 manifest entry. Copy to a new
   local fixture-app folder; don't use an installed copy. Create an empty
   exports folder under the same lab workspace. Never point the harness to a
   public binary, a user's installed copy, or a pre-populated export folder.
2. In fixture-app, invoke its packaged runtime:
   runtime\python.exe -I -B -m qryptpath.offline_inventory_portable_r1 --collect
   This creates a sibling fixture-app-data ledger, not a production registration.
3. Build NativeDialogLab.cs with the installed Framework64 v4.0.30319 csc in
   x64 mode and its WPF UIAutomationClient.dll, UIAutomationTypes.dll and
   WindowsBase.dll references. Run the harness with the exact fixture
   dashboard executable and the empty exports folder as its two arguments.
4. Rehash the lab SQLite before and after. Independently validate the actual
   saved CBOM against CycloneDX 1.6 Draft 7 and local SPDX/JSF subschemas,
   and inspect the actual saved PDF with pdfinfo.

## Outcome

Original UIA Invoke on the visible dashboard export button produced no modal
window in the lab process. HWND-targeted native buttons progressed through
the dialog stack without a product change. Consent refusal and Save As
cancellation produced no files; GUI Save As produced CBOM and PDF; an attempt
to save over an existing sentinel preserved it and no temporary files remained.
The specific in-app status text after the overwrite refusal was not qualified.
The authenticated lab ledger's file hash did not change. The CycloneDX schema
validated the actual saved CBOM, and independent Poppler parsed the A4 PDF.
This is not a production install, a user-desktop capture, a signing assertion,
or a full Windows accessibility qualification.

## R9 PQ plan and the three summary formats

With the exact R9 installed lab candidate and a new empty destination,
add the third argument --plan. This selects the separate Plan PQ consent
path (including cancellation), then exercises the real Windows Save As
for Plan PQ JSON and the CSV, JSON and HTML summaries. The driver uses
both visible button labels and localized accessibility names. Independently
compare group counts across the three summary files, verify the plan has
no automatic action or unobserved compatibility claims, and recheck the
ledger digest. This command does not configure the scheduler or change
the product.
