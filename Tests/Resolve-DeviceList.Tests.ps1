#Requires -Modules Pester
# The import of the console module in Resolve-DeviceList. The module writes an error while it loads when the console saved
# one site twice. That error must not stop the read when the ConfigMgr cmdlets are there.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:Root 'Module\LogAnalyzerCommon.psd1') -Force -DisableNameChecking
    $script:SavedAdminUi = $env:SMS_ADMIN_UI_PATH
    $bin = Join-Path $TestDrive 'bin'
    [void](New-Item -ItemType Directory -Path (Join-Path $bin 'i386') -Force)
    Set-Content -LiteralPath (Join-Path $bin 'ConfigurationManager.psd1') -Encoding Ascii -Value '@{ }'
    $env:SMS_ADMIN_UI_PATH = Join-Path $bin 'i386'
}

AfterAll {
    $env:SMS_ADMIN_UI_PATH = $script:SavedAdminUi
    Remove-Module -Name LogAnalyzerCommon -Force -ErrorAction SilentlyContinue
}

Describe 'Resolve-DeviceList and the import of the console module' {
    BeforeEach {
        Mock -ModuleName LogAnalyzerCommon Get-Module { } -ParameterFilter { $Name -eq 'ConfigurationManager' }
        Mock -ModuleName LogAnalyzerCommon Set-Location { }
        Mock -ModuleName LogAnalyzerCommon Write-Log { }
        InModuleScope LogAnalyzerCommon {
            function script:Get-CMCollectionMember { param($CollectionName) $null = $CollectionName; [pscustomobject]@{ Name = 'PC02' }; [pscustomobject]@{ Name = 'PC01' } }
            function script:Import-Module {
                [CmdletBinding()]
                param([Parameter(Position = 0)]$Name)
                $null = $Name
                $fault = New-Object System.InvalidOperationException("A drive with the name 'XYZ' already exists.")
                $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord($fault, 'DriveAlreadyExists', 'ResourceExists', $null)))
            }
        }
    }
    AfterEach {
        InModuleScope LogAnalyzerCommon {
            Remove-Item -LiteralPath 'function:\Import-Module', 'function:\Get-CMCollectionMember' -ErrorAction SilentlyContinue
        }
    }

    It 'reads the collection when the import reports a drive that exists already' {
        Mock -ModuleName LogAnalyzerCommon Get-Command { 'loaded' } -ParameterFilter { $Name -eq 'Get-CMSite' }

        $devices = @(Resolve-DeviceList -InputText 'Pilot' -IsCollection -SiteCode 'XYZ')

        $devices -join ',' | Should -Be 'PC01,PC02'
    }

    It 'fails and names the import error when the import gives no cmdlets' {
        Mock -ModuleName LogAnalyzerCommon Get-Command { } -ParameterFilter { $Name -eq 'Get-CMSite' }

        { Resolve-DeviceList -InputText 'Pilot' -IsCollection -SiteCode 'XYZ' } | Should -Throw '*did not load*already exists*'
    }
}
