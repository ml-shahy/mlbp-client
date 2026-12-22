@echo off
rem mlbpsdk launcher: finds mlbpsdk.jar next to this script, in ..\lib, or in ..\build\libs.
setlocal
set "HERE=%~dp0"
set "JAVA=java"
if defined JAVA_HOME set "JAVA=%JAVA_HOME%\bin\java"
for %%J in ("%HERE%mlbpsdk.jar" "%HERE%..\lib\mlbpsdk.jar" "%HERE%..\build\libs\mlbpsdk.jar") do (
  if exist %%J (
    "%JAVA%" %MLBPSDK_JAVA_OPTS% -jar %%J %*
    exit /b %ERRORLEVEL%
  )
)
echo mlbpsdk: mlbpsdk.jar not found (build it with: gradle sdkJar) 1>&2
exit /b 1
