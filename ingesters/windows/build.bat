@echo off
REM Build the Gravwell Windows ingester MSI.
REM   gravwell.ico (a real ICO file) must be present in this directory.
REM   Set ELAM_DRIVER to the path of an MVI-signed ELAM driver to build a PPL-capable
REM   package (see THREAT_INTELLIGENCE.md); leave it unset otherwise.
REM   build.bat [amd64^|arm64], default amd64. The arm64 MSI gets an _arm64 suffix.
set VERSION=5.10.3
set CGO_ENABLED=0
set GOOS=windows
set GOARCH=%1
if "%GOARCH%"=="" set GOARCH=amd64
set MSI=gravwell_windows_%VERSION%.msi
set WIXARCH=x64
if "%GOARCH%"=="arm64" (
	set MSI=gravwell_windows_%VERSION%_arm64.msi
	set WIXARCH=arm64
) else if not "%GOARCH%"=="amd64" (
	echo unsupported architecture %GOARCH%, use amd64 or arm64
	exit /b 1
)
REM embed gravwell.ico as the exe icon, go build links rsrc_windows_%GOARCH%.syso automatically
go run github.com/tc-hib/go-winres@v0.3.3 simply --icon gravwell.ico --arch %GOARCH% --manifest none || exit /b 1
go build -o gravwell_windows.exe . || exit /b 1
set ELAMDEF=
if defined ELAM_DRIVER set ELAMDEF=-dELAM_DRIVER="%ELAM_DRIVER%"
"%wix%"\bin\candle -arch %WIXARCH% -ext WixUtilExtension LicenseAgreementDlg_HK.wxs ConfigurationDlg.wxs WixUI_HK.wxs product.wxs -dVersion=%VERSION% %ELAMDEF% || exit /b 1
REM ICE61 flags AllowSameVersionUpgrades, which is intended: rebuilding a version must replace it, not install beside it
"%wix%"\bin\light -cultures:en-us -loc en-us.wxl -ext WixUIExtension -ext WixUtilExtension -sacl -spdb -sice:ICE61 -out %MSI% LicenseAgreementDlg_HK.wixobj WixUI_HK.wixobj product.wixobj ConfigurationDlg.wixobj || exit /b 1
