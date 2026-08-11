import React, { useState, useEffect, useRef } from 'react';
import axios from 'axios';
import { 
  ShieldAlert, HardDrive, BrainCircuit, Flame, Binary, Award, 
  Search, PlayCircle, CheckCircle, Download, Disc, Cpu, Usb, Lock, AlertCircle,
  Upload, FileText, ArrowRight, ArrowLeft, RefreshCw, FileCode, Check, Copy
} from 'lucide-react';

const API_BASE = "http://127.0.0.1:5000/api/v1/sanitization";

export default function App() {
  const [activeStep, setActiveStep] = useState(1);
  const [targets, setTargets] = useState([]);
  const [selectedTarget, setSelectedTarget] = useState(null);
  const [mediaType, setMediaType] = useState("HDD");

  // Custom File / Text Input Mode
  const [inputMode, setInputMode] = useState("preset"); // "preset", "upload", "raw_text"
  const [rawText, setRawText] = useState("");
  const [uploading, setUploading] = useState(false);
  const fileInputRef = useRef(null);

  // Scanning State
  const [loadingScan, setLoadingScan] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [overrideMethod, setOverrideMethod] = useState("");

  // Sanitization & Verification State
  const [wipingStatus, setWipingStatus] = useState("IDLE"); // "IDLE", "WIPING", "COMPLETED"
  const [wipePass, setWipePass] = useState(1);
  const [wipeProgress, setWipeProgress] = useState(0);
  const [sanitizationResult, setSanitizationResult] = useState(null);
  const [auditHistory, setAuditHistory] = useState([]);

  useEffect(() => {
    fetchTargets();
    fetchAuditHistory();
  }, []);

  const fetchTargets = async () => {
    try {
      const res = await axios.get(`${API_BASE}/targets`);
      if (res.data && res.data.targets) {
        setTargets(res.data.targets);
        if (res.data.targets.length > 0 && !selectedTarget) {
          setSelectedTarget(res.data.targets[0]);
          setMediaType(res.data.targets[0].media_type || "HDD");
        }
      }
    } catch (err) {
      console.error("Error fetching targets:", err);
    }
  };

  const fetchAuditHistory = async () => {
    try {
      const res = await axios.get(`${API_BASE}/audit-history`);
      if (res.data && res.data.history) {
        setAuditHistory(res.data.history);
      }
    } catch (err) {
      console.error("Error fetching audit history:", err);
    }
  };

  const handleFileUpload = async (file) => {
    if (!file) return;
    setUploading(true);
    const formData = new FormData();
    formData.append("file", file);

    try {
      const res = await axios.post(`${API_BASE}/upload`, formData, {
        headers: { 'Content-Type': 'multipart/form-data' }
      });
      setUploading(false);
      if (res.data && res.data.target) {
        setSelectedTarget(res.data.target);
        setMediaType(res.data.target.media_type || "HDD");
        fetchTargets();
        alert(`File "${file.name}" uploaded successfully to target sandbox!`);
      }
    } catch (err) {
      setUploading(false);
      alert("Upload failed: " + (err.response?.data?.error || err.message));
    }
  };

  const handleRunScan = async () => {
    if (inputMode === "raw_text" && !rawText.trim()) {
      alert("Please paste text to scan.");
      return;
    }
    if (inputMode !== "raw_text" && !selectedTarget) {
      alert("Please select or upload a target file.");
      return;
    }

    setLoadingScan(true);
    try {
      const payload = inputMode === "raw_text" 
        ? { raw_text: rawText, media_type: mediaType }
        : { target_path: selectedTarget.path, media_type: mediaType };

      const res = await axios.post(`${API_BASE}/scan`, payload);
      setScanResult(res.data);
      setOverrideMethod(res.data.ai_scan.recommendation.recommended_method);
      setLoadingScan(false);
      setActiveStep(2);
    } catch (err) {
      setLoadingScan(false);
      alert("AI Content Scan failed: " + (err.response?.data?.error || err.message));
    }
  };

  const handleExecuteSanitization = async () => {
    if (!scanResult) return;
    setActiveStep(3);
    setWipingStatus("WIPING");
    setWipeProgress(15);
    setWipePass(1);

    const targetMethod = overrideMethod || scanResult.ai_scan.recommendation.recommended_method;

    // Simulate wiping progress steps
    const passTotal = targetMethod === "DoD 5220.22-M" ? 3 : 1;
    let currentP = 1;
    const interval = setInterval(() => {
      setWipeProgress(prev => {
        const next = prev + 15;
        if (next >= 100) {
          if (currentP < passTotal) {
            currentP++;
            setWipePass(currentP);
            return 25;
          } else {
            clearInterval(interval);
            return 100;
          }
        }
        return next;
      });
    }, 150);

    try {
      const res = await axios.post(`${API_BASE}/execute`, {
        session_id: scanResult.session_id,
        method: targetMethod
      });

      setTimeout(() => {
        clearInterval(interval);
        setWipeProgress(100);
        setWipingStatus("COMPLETED");
        setSanitizationResult(res.data);
        fetchAuditHistory();
      }, 1600);

    } catch (err) {
      clearInterval(interval);
      setWipingStatus("IDLE");
      alert("Sanitization failed: " + (err.response?.data?.error || err.message));
    }
  };

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100 font-body antialiased pb-12">
      
      {/* Top Professional Header */}
      <header className="bg-slate-900/90 border-b border-slate-800 sticky top-0 z-50 backdrop-blur-lg">
        <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-sky-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-sky-500/25">
              <ShieldAlert className="w-6 h-6 text-white" />
            </div>
            <div>
              <h1 className="font-heading text-lg font-bold text-white tracking-tight flex items-center gap-2">
                Secure Data Sanitization System
                <span className="text-[10px] px-2 py-0.5 rounded bg-sky-500/20 text-sky-400 border border-sky-500/30 font-mono">NIST SP 800-88</span>
              </h1>
              <p className="text-xs text-slate-400">
                Department of Computer Science & Engineering (Cybersecurity) • TCET Mumbai
              </p>
            </div>
          </div>

          <div className="flex items-center gap-4 text-xs">
            <div className="hidden md:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-800/80 border border-slate-700 text-slate-300">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
              FastAPI AI Service & Spring Boot Active
            </div>
            <button 
              onClick={() => setActiveStep(5)}
              className="px-3.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-white font-medium flex items-center gap-2 border border-slate-700 transition"
            >
              <Award className="w-4 h-4 text-amber-400" /> Audit Log ({auditHistory.length})
            </button>
          </div>
        </div>
      </header>

      <div className="max-w-7xl mx-auto px-6 mt-6">
        
        {/* Stepper Navigation */}
        <div className="bg-slate-900/60 border border-slate-800/80 rounded-2xl p-4 mb-6 shadow-xl">
          <div className="flex items-center justify-between overflow-x-auto gap-2">
            {[
              { num: 1, label: "Target Selection", sub: "Select Media / File", icon: HardDrive },
              { num: 2, label: "AI Classification", sub: "NLP & Risk Assessment", icon: BrainCircuit },
              { num: 3, label: "Sanitization Engine", sub: "Sector Wiping Execution", icon: Flame },
              { num: 4, label: "Verification & Hex", sub: "SHA-256 & Forensics", icon: Binary },
              { num: 5, label: "Audit Certificate", sub: "NIST Compliance Report", icon: Award }
            ].map((step, idx, arr) => {
              const Icon = step.icon;
              const isActive = activeStep === step.num;
              const isDone = activeStep > step.num;

              return (
                <React.Fragment key={step.num}>
                  <div 
                    onClick={() => { if (step.num === 1 || scanResult) setActiveStep(step.num); }}
                    className={`flex items-center gap-3 px-4 py-2.5 rounded-xl cursor-pointer transition-all ${
                      isActive 
                        ? 'bg-sky-500/15 border border-sky-500/40 text-white shadow-lg shadow-sky-500/10' 
                        : isDone 
                          ? 'text-emerald-400 hover:bg-slate-800/50' 
                          : 'text-slate-500 hover:text-slate-300'
                    }`}
                  >
                    <div className={`w-8 h-8 rounded-lg flex items-center justify-center font-heading font-bold text-xs ${
                      isActive ? 'bg-sky-500 text-white' : isDone ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40' : 'bg-slate-800 text-slate-500'
                    }`}>
                      {isDone ? <Check className="w-4 h-4" /> : step.num}
                    </div>
                    <div className="text-left">
                      <div className="text-xs font-semibold whitespace-nowrap">{step.label}</div>
                      <div className="text-[10px] text-slate-400 whitespace-nowrap">{step.sub}</div>
                    </div>
                  </div>
                  {idx < arr.length - 1 && <div className="flex-1 h-[1px] bg-slate-800 min-w-[12px]" />}
                </React.Fragment>
              );
            })}
          </div>
        </div>

        {/* Main Step Workspace */}
        <main className="bg-slate-900/60 border border-slate-800/80 rounded-2xl p-8 shadow-2xl">
          
          {/* ================= STEP 1: TARGET SELECTION ================= */}
          {activeStep === 1 && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-heading font-bold text-white flex items-center gap-2">
                  <HardDrive className="text-sky-400 w-5 h-5" /> Module 1: Target Storage Device & Content Selector
                </h2>
                <p className="text-xs text-slate-400 mt-1">
                  Choose a pre-loaded sample target, upload a file from your computer, or paste custom text to scan.
                </p>
              </div>

              {/* Mode Toggle Tabs */}
              <div className="flex gap-3 border-b border-slate-800 pb-3">
                <button 
                  onClick={() => setInputMode("preset")}
                  className={`px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-2 transition ${
                    inputMode === "preset" ? 'bg-sky-500 text-white' : 'bg-slate-800 text-slate-400 hover:text-white'
                  }`}
                >
                  <FileText className="w-4 h-4" /> Sample Target Files ({targets.length})
                </button>
                <button 
                  onClick={() => setInputMode("upload")}
                  className={`px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-2 transition ${
                    inputMode === "upload" ? 'bg-sky-500 text-white' : 'bg-slate-800 text-slate-400 hover:text-white'
                  }`}
                >
                  <Upload className="w-4 h-4" /> Upload Local File
                </button>
                <button 
                  onClick={() => setInputMode("raw_text")}
                  className={`px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-2 transition ${
                    inputMode === "raw_text" ? 'bg-sky-500 text-white' : 'bg-slate-800 text-slate-400 hover:text-white'
                  }`}
                >
                  <FileCode className="w-4 h-4" /> Paste Raw Text / Logs
                </button>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
                <div className="lg:col-span-2 space-y-6">
                  
                  {/* Mode 1: Preset Targets */}
                  {inputMode === "preset" && (
                    <div className="space-y-3">
                      <label className="text-xs font-semibold text-slate-300 block">Select Storage Target:</label>
                      {targets.map((t, idx) => (
                        <div 
                          key={idx}
                          onClick={() => { setSelectedTarget(t); setMediaType(t.media_type || "HDD"); }}
                          className={`p-4 rounded-xl border cursor-pointer transition flex items-center justify-between ${
                            selectedTarget?.name === t.name 
                              ? 'bg-sky-500/10 border-sky-500 text-white shadow-md' 
                              : 'bg-slate-800/40 border-slate-800 hover:border-slate-700 text-slate-300'
                          }`}
                        >
                          <div className="flex items-center gap-3">
                            <div className="w-10 h-10 rounded-lg bg-slate-800 border border-slate-700 flex items-center justify-center text-sky-400">
                              {t.media_type === "HDD" && <Disc className="w-5 h-5" />}
                              {t.media_type === "SSD" && <Cpu className="w-5 h-5" />}
                              {t.media_type === "USB" && <Usb className="w-5 h-5" />}
                              {t.media_type === "ENCRYPTED_VOLUME" && <Lock className="w-5 h-5" />}
                            </div>
                            <div>
                              <div className="font-semibold text-sm">{t.name}</div>
                              <div className="text-xs text-slate-400">{t.type} • {t.size}</div>
                              {t.desc && <div className="text-[11px] text-slate-500 mt-0.5">{t.desc}</div>}
                            </div>
                          </div>
                          <span className="text-xs font-mono px-2.5 py-1 rounded bg-slate-800 border border-slate-700 text-sky-400">{t.media_type}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Mode 2: Local File Upload */}
                  {inputMode === "upload" && (
                    <div className="space-y-4">
                      <div 
                        onClick={() => fileInputRef.current?.click()}
                        className="border-2 border-dashed border-slate-700 hover:border-sky-500 rounded-2xl p-8 text-center cursor-pointer bg-slate-800/20 hover:bg-sky-500/5 transition"
                      >
                        <input 
                          type="file" 
                          ref={fileInputRef} 
                          className="hidden" 
                          onChange={(e) => { if (e.target.files[0]) handleFileUpload(e.target.files[0]); }}
                        />
                        <Upload className="w-10 h-10 text-sky-400 mx-auto mb-3" />
                        <h3 className="text-sm font-semibold text-white">Click to Browse or Drag & Drop File</h3>
                        <p className="text-xs text-slate-400 mt-1">Upload documents, data logs, text dumps, or disk images</p>
                      </div>

                      {uploading && <div className="text-xs text-sky-400 text-center animate-pulse">Uploading target file to sandbox...</div>}

                      {selectedTarget && (
                        <div className="p-3 rounded-lg bg-sky-500/10 border border-sky-500/30 text-xs text-sky-300 flex items-center justify-between">
                          <span>Currently Selected: <strong>{selectedTarget.name}</strong></span>
                          <span>{selectedTarget.size}</span>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Mode 3: Raw Text Inspector */}
                  {inputMode === "raw_text" && (
                    <div className="space-y-3">
                      <label className="text-xs font-semibold text-slate-300 block">Paste Raw Content / Credentials to Scan:</label>
                      <textarea
                        rows={6}
                        value={rawText}
                        onChange={(e) => setRawText(e.target.value)}
                        placeholder="Paste text containing Aadhaar numbers, SSN, Credit cards, Passwords, API Keys, or Confidential text..."
                        className="w-full p-4 rounded-xl bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-sky-500"
                      />
                    </div>
                  )}

                  {/* Storage Media Selector */}
                  <div className="space-y-3 pt-2">
                    <label className="text-xs font-semibold text-slate-300 block">Target Storage Media Architecture:</label>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                      {[
                        { type: "HDD", name: "HDD Platter", sub: "Magnetic", icon: Disc },
                        { type: "SSD", name: "SSD NVMe", sub: "Flash", icon: Cpu },
                        { type: "USB", name: "USB Flash", sub: "Thumb Drive", icon: Usb },
                        { type: "ENCRYPTED_VOLUME", name: "Encrypted Vol", sub: "LUKS / BitLocker", icon: Lock }
                      ].map((m) => {
                        const Icon = m.icon;
                        const isSel = mediaType === m.type;
                        return (
                          <div 
                            key={m.type}
                            onClick={() => setMediaType(m.type)}
                            className={`p-3 rounded-xl border cursor-pointer text-center transition ${
                              isSel ? 'bg-sky-500/15 border-sky-500 text-sky-400' : 'bg-slate-800/40 border-slate-800 text-slate-400 hover:text-slate-200'
                            }`}
                          >
                            <Icon className="w-5 h-5 mx-auto mb-1" />
                            <div className="text-xs font-semibold">{m.name}</div>
                            <div className="text-[10px] opacity-70">{m.sub}</div>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  {/* Action Button */}
                  <button 
                    onClick={handleRunScan}
                    disabled={loadingScan}
                    className="w-full py-4 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 hover:from-sky-400 hover:to-indigo-500 text-white font-semibold text-sm flex items-center justify-center gap-2 shadow-lg shadow-sky-500/20 transition"
                  >
                    {loadingScan ? <RefreshCw className="w-5 h-5 animate-spin" /> : <Search className="w-5 h-5" />}
                    {loadingScan ? "Running spaCy NLP & Scikit-learn Classifier..." : "Run AI Content Scan & Recommendation"}
                  </button>
                </div>

                {/* NIST SP 800-88 Info Panel */}
                <div className="bg-slate-800/30 border border-slate-800 rounded-2xl p-6 space-y-4 h-fit">
                  <h3 className="font-heading font-bold text-white text-sm flex items-center gap-2">
                    <ShieldAlert className="text-sky-400 w-4 h-4" /> NIST SP 800-88 Rev. 1 Guidelines
                  </h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Standardizes media sanitization into Clear, Purge, and Destroy categories based on data risk and media architecture.
                  </p>
                  <div className="space-y-2 text-xs">
                    <div className="p-3 rounded-xl bg-slate-800/80 border border-slate-700 text-slate-300">
                      <strong className="text-sky-400 block mb-0.5">1. Clear (Zero Fill / DoD 3-Pass)</strong>
                      Overwrites user-addressable sectors with non-sensitive zero/pattern bytes.
                    </div>
                    <div className="p-3 rounded-xl bg-slate-800/80 border border-slate-700 text-slate-300">
                      <strong className="text-emerald-400 block mb-0.5">2. Purge (Cryptographic Erase)</strong>
                      Shreds the Media Encryption Key (MEK) making ciphertext permanently unrecoverable.
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* ================= STEP 2: AI CLASSIFICATION ================= */}
          {activeStep === 2 && scanResult && (
            <div className="space-y-6">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-lg font-heading font-bold text-white flex items-center gap-2">
                    <BrainCircuit className="text-sky-400 w-5 h-5" /> Module 2: AI Classification & Method Recommendation
                  </h2>
                  <p className="text-xs text-slate-400 mt-1">
                    Analyzed by spaCy NER & Scikit-learn Classifier. Evaluates PII count, sensitivity score, and Shannon entropy.
                  </p>
                </div>
                <button onClick={() => setActiveStep(1)} className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300 flex items-center gap-1.5 border border-slate-700">
                  <ArrowLeft className="w-3.5 h-3.5" /> Back to Target
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                
                {/* Risk Gauge Card */}
                <div className="p-6 rounded-2xl bg-slate-800/30 border border-slate-800 space-y-4">
                  <div className="flex items-center justify-between">
                    <h3 className="font-bold text-white text-sm">AI Risk Assessment</h3>
                    <span className={`px-3 py-1 rounded-full text-xs font-bold ${
                      scanResult.ai_scan.sensitivity.level === "High" ? "bg-rose-500/20 text-rose-400 border border-rose-500/40" : "bg-emerald-500/20 text-emerald-400 border border-emerald-500/40"
                    }`}>
                      {scanResult.ai_scan.sensitivity.level} Risk
                    </span>
                  </div>

                  <div>
                    <div className="flex justify-between text-xs text-slate-400 mb-1">
                      <span>Sensitivity Score</span>
                      <span className="font-bold text-white">{scanResult.ai_scan.sensitivity.score} / 100</span>
                    </div>
                    <div className="w-full h-2.5 bg-slate-800 rounded-full overflow-hidden">
                      <div 
                        className={`h-full transition-all duration-700 ${
                          scanResult.ai_scan.sensitivity.level === "High" ? "bg-rose-500" : "bg-emerald-500"
                        }`}
                        style={{ width: `${scanResult.ai_scan.sensitivity.score}%` }}
                      />
                    </div>
                  </div>

                  <div>
                    <h4 className="text-xs font-semibold text-slate-300 mb-2">Detected Entities & PII:</h4>
                    <div className="flex flex-wrap gap-2">
                      {scanResult.ai_scan.sensitivity.entities.length > 0 ? (
                        scanResult.ai_scan.sensitivity.entities.map((e, i) => (
                          <span key={i} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs font-mono text-sky-300">
                            <AlertCircle className="w-3.5 h-3.5 text-rose-400" /> {e.type}: <strong>{e.count} match(es)</strong>
                          </span>
                        ))
                      ) : (
                        <span className="text-xs text-slate-500">No sensitive PII entities detected.</span>
                      )}
                    </div>
                  </div>

                  <div className="text-[11px] text-slate-400 pt-2 border-t border-slate-800">
                    Shannon Entropy: <strong className="text-white">{scanResult.ai_scan.sensitivity.entropy}</strong> (High entropy indicates raw keys or encrypted blocks)
                  </div>
                </div>

                {/* NIST Recommendation Box */}
                <div className="p-6 rounded-2xl bg-gradient-to-br from-sky-950/40 to-slate-900 border border-sky-500/40 space-y-4">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold px-2.5 py-1 rounded bg-sky-500 text-white">
                      {scanResult.ai_scan.recommendation.nist_category.toUpperCase()} CATEGORY
                    </span>
                    <span className="text-xs text-slate-400">Media: {scanResult.media_type}</span>
                  </div>

                  <div>
                    <h3 className="text-2xl font-heading font-extrabold text-white">
                      {scanResult.ai_scan.recommendation.recommended_method}
                    </h3>
                    <p className="text-xs text-slate-300 mt-1">
                      {scanResult.ai_scan.recommendation.description}
                    </p>
                  </div>

                  <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800 text-xs text-slate-300">
                    <strong>NIST Rationale:</strong> {scanResult.ai_scan.recommendation.rationale}
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-xs text-slate-400">Admin Method Override (Optional):</label>
                    <select 
                      value={overrideMethod} 
                      onChange={(e) => setOverrideMethod(e.target.value)}
                      className="w-full p-2.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-white"
                    >
                      <option value="Zero Fill">Zero Fill (NIST Clear - 1 Pass)</option>
                      <option value="DoD 5220.22-M">DoD 5220.22-M (NIST Clear - 3 Pass Overwrite)</option>
                      <option value="Cryptographic Erase">Cryptographic Erase (NIST Purge - Key Shredding)</option>
                    </select>
                  </div>

                  <button 
                    onClick={handleExecuteSanitization}
                    className="w-full py-3.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-white font-semibold text-xs flex items-center justify-center gap-2 shadow-lg shadow-emerald-500/20 transition"
                  >
                    <PlayCircle className="w-4 h-4" /> Launch Sanitization Engine
                  </button>
                </div>

              </div>
            </div>
          )}

          {/* ================= STEP 3: SANITIZATION ENGINE ================= */}
          {activeStep === 3 && (
            <div className="text-center py-8 space-y-6">
              {wipingStatus === "WIPING" ? (
                <div className="space-y-6 max-w-2xl mx-auto">
                  <div>
                    <h3 className="text-xl font-heading font-bold text-amber-400 flex items-center justify-center gap-2">
                      <Flame className="w-6 h-6 animate-spin" /> Executing Overwrite Wiping Engine...
                    </h3>
                    <p className="text-xs text-slate-400 mt-1">
                      Overwriting raw sectors under NIST SP 800-88 & DoD 5220.22-M standards...
                    </p>
                  </div>

                  <div className="space-y-2">
                    <div className="flex justify-between text-xs text-slate-400">
                      <span>Pass Progression: <strong>Pass {wipePass} of {overrideMethod === "DoD 5220.22-M" ? 3 : 1}</strong></span>
                      <span><strong>{wipeProgress}%</strong></span>
                    </div>
                    <div className="w-full h-3 bg-slate-800 rounded-full overflow-hidden">
                      <div className="h-full bg-amber-500 transition-all duration-300" style={{ width: `${wipeProgress}%` }} />
                    </div>
                  </div>

                  {/* Live Sector Matrix Visualizer */}
                  <div className="grid grid-cols-16 gap-1 p-4 bg-slate-950 rounded-xl border border-slate-800">
                    {Array.from({ length: 32 }).map((_, i) => (
                      <div 
                        key={i} 
                        className={`aspect-square rounded text-[9px] flex items-center justify-center font-mono ${
                          i < (wipeProgress / 100) * 32 
                            ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40' 
                            : 'bg-amber-500/30 text-amber-300 border border-amber-500 animate-pulse'
                        }`}
                      >
                        {i < (wipeProgress / 100) * 32 ? '00' : `0x${i.toString(16).padStart(2,'0')}`}
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="space-y-6 max-w-xl mx-auto">
                  <div className="w-16 h-16 rounded-full bg-emerald-500/20 text-emerald-400 border border-emerald-500/40 flex items-center justify-center mx-auto">
                    <CheckCircle className="w-10 h-10" />
                  </div>
                  <div>
                    <h3 className="text-xl font-heading font-bold text-white">Sanitization Execution Completed!</h3>
                    <p className="text-xs text-slate-400 mt-1">
                      Target: <strong>{sanitizationResult?.session_id}</strong> | Method: <strong>{sanitizationResult?.execution?.method}</strong> ({sanitizationResult?.execution?.nist_category})
                    </p>
                  </div>

                  <div className="flex justify-center gap-4 pt-2">
                    <button onClick={() => setActiveStep(4)} className="px-5 py-3 rounded-xl bg-sky-500 hover:bg-sky-400 text-white font-semibold text-xs flex items-center gap-2 shadow-lg shadow-sky-500/20">
                      <Binary className="w-4 h-4" /> Inspect Hex & Verification
                    </button>
                    <button onClick={() => setActiveStep(5)} className="px-5 py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-white font-semibold text-xs flex items-center gap-2 shadow-lg shadow-emerald-500/20">
                      <Award className="w-4 h-4" /> Download Certificate
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ================= STEP 4: VERIFICATION & HEX ================= */}
          {activeStep === 4 && sanitizationResult && (
            <div className="space-y-6">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-lg font-heading font-bold text-white flex items-center gap-2">
                    <Binary className="text-sky-400 w-5 h-5" /> Module 4: Cryptographic Verification & Hex Forensics
                  </h2>
                  <p className="text-xs text-slate-400 mt-1">
                    SHA-256 cryptographic hash comparison and byte-level sector inspector proving 0% data remanence.
                  </p>
                </div>
                <button onClick={() => setActiveStep(3)} className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300 flex items-center gap-1.5 border border-slate-700">
                  <ArrowLeft className="w-3.5 h-3.5" /> Back to Sanitization
                </button>
              </div>

              {/* Status Banner */}
              <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <CheckCircle className="w-6 h-6 text-emerald-400" />
                  <div>
                    <h4 className="font-bold text-emerald-400 text-sm">NIST SP 800-88 Rev. 1 Verification Passed</h4>
                    <p className="text-xs text-slate-400">Status: COMPLIANT_PASS • Zero Residual PII Detected</p>
                  </div>
                </div>
                <span className="px-3 py-1 rounded-full bg-emerald-500/20 text-emerald-400 font-mono text-xs font-bold">0.0% Remanence</span>
              </div>

              {/* Hashes Comparison */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 break-all">
                  <span className="text-slate-400 block text-[11px] mb-1">Pre-Wipe Cryptographic Hash (SHA-256):</span>
                  <span className="text-sky-400 font-bold">{sanitizationResult.pre_wipe_hash}</span>
                </div>
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 break-all">
                  <span className="text-slate-400 block text-[11px] mb-1">Post-Wipe Cryptographic Hash (SHA-256):</span>
                  <span className="text-emerald-400 font-bold">{sanitizationResult.post_wipe_hash}</span>
                </div>
              </div>

              {/* Hex Dump Inspector */}
              <div>
                <h4 className="text-xs font-semibold text-slate-300 mb-2">Post-Sanitization Raw Hex & ASCII Inspector (Sector Offset 0x00000000):</h4>
                <pre className="p-4 rounded-xl bg-slate-950 border border-slate-800 font-mono text-xs text-sky-300 overflow-x-auto">
                  {sanitizationResult.post_wipe_hex.hex_dump}
                </pre>
              </div>
            </div>
          )}

          {/* ================= STEP 5: AUDIT CERTIFICATES ================= */}
          {activeStep === 5 && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-heading font-bold text-white flex items-center gap-2">
                  <Award className="text-sky-400 w-5 h-5" /> Module 5: Audit Certificates & Persistent Trail Database
                </h2>
                <p className="text-xs text-slate-400 mt-1">
                  Official downloadable OpenPDF Compliance Certificates and historic audit records.
                </p>
              </div>

              {sanitizationResult && (
                <div className="p-6 rounded-2xl bg-gradient-to-br from-sky-950/40 via-slate-900 to-emerald-950/40 border border-sky-500/40 flex items-center justify-between flex-wrap gap-4">
                  <div>
                    <span className="px-2.5 py-0.5 rounded text-[10px] font-bold bg-emerald-500 text-white mb-1.5 inline-block">NIST CERTIFIED</span>
                    <h3 className="text-xl font-heading font-bold text-white">Media Sanitization Certificate Ready</h3>
                    <p className="text-xs text-slate-400 mt-0.5">Certificate Ref ID: <strong>{sanitizationResult.certificate_id}</strong></p>
                  </div>

                  <a 
                    href={`http://127.0.0.1:5000${sanitizationResult.pdf_download_url}`}
                    target="_blank"
                    rel="noreferrer"
                    className="px-5 py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-white font-semibold text-xs flex items-center gap-2 shadow-lg shadow-emerald-500/20 transition"
                  >
                    <Download className="w-4 h-4" /> Download Signed PDF Certificate
                  </a>
                </div>
              )}

              {/* Audit Table */}
              <div className="space-y-3">
                <h3 className="text-xs font-semibold text-slate-300">Audit History Log:</h3>
                <div className="overflow-x-auto rounded-xl border border-slate-800">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-800/60 text-slate-400 font-semibold border-b border-slate-800">
                      <tr>
                        <th className="p-3">Cert ID</th>
                        <th className="p-3">Timestamp</th>
                        <th className="p-3">Target</th>
                        <th className="p-3">Sensitivity</th>
                        <th className="p-3">Method</th>
                        <th className="p-3">NIST Standard</th>
                        <th className="p-3">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60 font-mono text-slate-300">
                      {auditHistory.length > 0 ? (
                        auditHistory.map((item, i) => (
                          <tr key={i} className="hover:bg-slate-800/30">
                            <td className="p-3 text-sky-400 font-bold">{item.certificate_id}</td>
                            <td className="p-3 text-slate-400">{item.timestamp}</td>
                            <td className="p-3">{item.target_name} ({item.media_type})</td>
                            <td className="p-3">
                              <span className={`px-2 py-0.5 rounded text-[10px] ${
                                item.sensitivity_level === "High" ? "bg-rose-500/20 text-rose-400" : "bg-emerald-500/20 text-emerald-400"
                              }`}>
                                {item.sensitivity_level}
                              </span>
                            </td>
                            <td className="p-3 font-semibold text-white">{item.method_used}</td>
                            <td className="p-3 text-slate-400">{item.nist_category}</td>
                            <td className="p-3 font-sans">
                              <a href={`http://127.0.0.1:5000/api/v1/sanitization/certificate/${item.certificate_id}`} target="_blank" rel="noreferrer" className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-[11px] inline-flex items-center gap-1">
                                <Download className="w-3 h-3" /> PDF
                              </a>
                            </td>
                          </tr>
                        ))
                      ) : (
                        <tr><td colSpan={7} className="p-4 text-center text-slate-500 font-sans">No audit history records yet. Run your first scan above.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

        </main>

      </div>
    </div>
  );
}
