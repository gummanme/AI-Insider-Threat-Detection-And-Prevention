@echo off
setlocal
echo ======================================================================
echo   AI INSIDER THREAT DETECTION SYSTEM - MODEL LAUNCHER
echo   Deep Learning Triad: CNN (Pattern) + RNN (LSTM) + GNN (GraphSAGE)
echo ======================================================================
echo.
echo Select an option:
echo   1. Run Deep Learning Live Demonstration (CNN + RNN + GNN)
echo   2. Check Status and Metrics of All Models
echo   3. Run / Evaluate CNN Autoencoder (Pattern Recognition)
echo   4. Run / Evaluate GNN Autoencoder (GraphSAGE Relationships)
echo   5. Run / Evaluate RNN Autoencoder (LSTM Sequence Modeling)
echo   6. Run SHAP Explainability Engine
echo   7. Run Fusion Engine (Risk Score Synthesis)
echo   8. Start FastAPI Backend Server
echo   9. Run Full Pipeline
echo.
set /p choice="Enter your choice (1-9): "

if "%choice%"=="1" (
    python scripts/run_models_unified.py --demo
) else if "%choice%"=="2" (
    python scripts/run_models_unified.py --status
) else if "%choice%"=="3" (
    python scripts/run_cnn.py --epochs 5 --sample 30000
) else if "%choice%"=="4" (
    python scripts/run_gnn.py
) else if "%choice%"=="5" (
    python scripts/run_lstm.py
) else if "%choice%"=="6" (
    python scripts/run_shap_explainability.py
) else if "%choice%"=="7" (
    python scripts/run_fusion_engine.py
) else if "%choice%"=="8" (
    echo Starting FastAPI server at http://127.0.0.1:8000 ...
    uvicorn backend.app.main:app --reload
) else if "%choice%"=="9" (
    echo Running full verification pipeline...
    python scripts/run_gnn.py
    python scripts/run_cnn.py --epochs 2 --sample 10000
    python scripts/run_fusion_engine.py
    python scripts/run_models_unified.py --demo
) else (
    echo Invalid selection.
)

pause
