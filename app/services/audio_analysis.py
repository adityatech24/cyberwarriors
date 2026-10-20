"""
EvidenceShield AI - Audio Analysis Service
"""
import json
import os
from pathlib import Path

from app.extensions import db
from app.models import AnalysisRecord, ForensicFinding
from app.services.metadata_analysis import extract_audio_metadata


def analyze_audio(ev, record: AnalysisRecord, config: dict):
    """Run full audio analysis pipeline."""

    metadata = extract_audio_metadata(ev.file_path)
    record.metadata_json = json.dumps(metadata)
    db.session.commit()

    findings = []
    findings += _metadata_findings(metadata, ev)

    # Signal analysis
    signal_findings, waveform_path, spectrogram_path = _signal_analysis(
        ev.file_path, ev.id, config
    )
    findings += signal_findings

    if waveform_path:
        record.waveform_image_path = waveform_path
    if spectrogram_path:
        record.spectrogram_image_path = spectrogram_path

    # AI voice limitation notice
    findings.append(ForensicFinding(
        title="AI-Generated Voice Detection",
        category="Audio Signal Analysis",
        severity="Informational",
        result_type="unavailable",
        evidence="N/A",
        explanation=(
            "AI-generated voice authenticity cannot be conclusively determined "
            "by the currently available analysis. Specialised deep learning classifiers "
            "trained on current generative models would be required."
        ),
        detection_method="Not available in this platform version.",
        limitations=(
            "No AI-voice detector is implemented. "
            "Do not use absence of this check as evidence of authenticity."
        ),
    ))

    for f in findings:
        f.analysis_record_id = record.id
        db.session.add(f)
    db.session.commit()

    record.summary = _build_summary(findings, metadata)
    db.session.commit()
    return record


# ─────────────────────────────────────────────────────────────────────────────
# Metadata Findings
# ─────────────────────────────────────────────────────────────────────────────

def _metadata_findings(metadata: dict, ev) -> list:
    findings = []

    duration = metadata.get("duration_seconds")
    if duration is None:
        findings.append(ForensicFinding(
            title="Audio Duration Could Not Be Determined",
            category="File Format Validation",
            severity="Low",
            result_type="inconclusive",
            evidence="Duration field absent from metadata.",
            explanation="Audio duration could not be parsed. File may be corrupted or in an unsupported format.",
            detection_method="Mutagen / wave metadata extraction",
            limitations="Some codecs may not expose duration.",
        ))
    else:
        findings.append(ForensicFinding(
            title="Audio File Information",
            category="File Format Validation",
            severity="Informational",
            result_type="no_anomaly",
            evidence=(
                f"Duration={duration:.2f}s, "
                f"SampleRate={metadata.get('sample_rate')}Hz, "
                f"Channels={metadata.get('channels')}, "
                f"Codec={metadata.get('codec', 'N/A')}"
            ),
            explanation="Basic audio properties extracted.",
            detection_method="Mutagen / wave metadata extraction",
            limitations="None.",
        ))

    # Tags check
    tags = metadata.get("tags", {})
    if tags:
        findings.append(ForensicFinding(
            title="Audio Embedded Tags Present",
            category="Metadata Consistency",
            severity="Informational",
            result_type="no_anomaly",
            evidence=str(tags)[:500],
            explanation="Embedded ID3/APEv2/Vorbis comment tags found.",
            detection_method="Mutagen tag extraction",
            limitations="Tags can be edited independently of audio content.",
        ))

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# Signal Analysis
# ─────────────────────────────────────────────────────────────────────────────

def _signal_analysis(path: str, file_id: str, config: dict):
    """
    Attempt signal analysis using scipy/numpy (wav files) or librosa.
    Returns (findings_list, waveform_path, spectrogram_path).
    """
    findings = []
    waveform_path = None
    spectrogram_path = None
    upload_dir = Path(config.get("UPLOAD_FOLDER", "storage"))
    plots_dir = upload_dir / "plots"
    plots_dir.mkdir(parents=True, exist_ok=True)

    # ── Try loading audio ────────────────────────────────────────────────────
    sr, data = None, None
    source = "none"

    # Try scipy/wave for WAV
    try:
        from scipy.io import wavfile
        sr, data = wavfile.read(path)
        source = "scipy"
    except Exception:
        pass

    # Try librosa as fallback
    if data is None:
        try:
            import librosa
            import numpy as np
            data_float, sr = librosa.load(path, sr=None, mono=False)
            # Convert to int-like for consistency
            data = data_float
            source = "librosa"
        except Exception:
            pass

    if data is None:
        findings.append(ForensicFinding(
            title="Audio Signal Analysis Unavailable",
            category="Audio Signal Analysis",
            severity="Informational",
            result_type="unavailable",
            evidence="Could not decode audio with available libraries.",
            explanation=(
                "Install scipy and/or librosa for signal-level analysis. "
                "WAV files are supported without additional codecs."
            ),
            detection_method="N/A",
            limitations="Signal analysis requires scipy or librosa.",
        ))
        return findings, None, None

    import numpy as np

    # Normalize to float mono
    try:
        if hasattr(data, "ndim") and data.ndim > 1:
            mono = data.mean(axis=-1 if source == "scipy" else 0).astype(np.float32)
        else:
            mono = np.array(data, dtype=np.float32)

        if mono.max() > 1.0:
            mono = mono / (np.iinfo(np.int16).max + 1)
    except Exception as exc:
        findings.append(ForensicFinding(
            title="Signal Normalization Error",
            category="Audio Signal Analysis",
            severity="Informational",
            result_type="inconclusive",
            evidence=str(exc),
            explanation="Could not normalize audio signal for analysis.",
            detection_method="NumPy",
            limitations="N/A",
        ))
        return findings, None, None

    # ── Basic signal stats ───────────────────────────────────────────────────
    rms = float(np.sqrt(np.mean(mono ** 2)))
    peak = float(np.max(np.abs(mono)))
    duration_s = len(mono) / sr

    findings.append(ForensicFinding(
        title="Audio Signal Statistics",
        category="Audio Signal Analysis",
        severity="Informational",
        result_type="no_anomaly",
        evidence=f"RMS={rms:.4f}, Peak={peak:.4f}, Duration={duration_s:.2f}s, SampleRate={sr}Hz",
        explanation="Fundamental signal measurements extracted.",
        detection_method=f"NumPy / {source}",
        limitations="None.",
    ))

    # ── Silence regions ──────────────────────────────────────────────────────
    silence_threshold = 0.01
    frame_size = sr // 10  # 100 ms frames
    frames = [mono[i:i+frame_size] for i in range(0, len(mono) - frame_size, frame_size)]
    silent_frames = [i for i, f in enumerate(frames) if np.sqrt(np.mean(f ** 2)) < silence_threshold]
    silence_ratio = len(silent_frames) / len(frames) if frames else 0

    if silence_ratio > 0.4:
        findings.append(ForensicFinding(
            title="High Silence Ratio Detected",
            category="Audio Signal Analysis",
            severity="Low",
            result_type="suspicious",
            evidence=f"Silence ratio: {silence_ratio:.1%}",
            explanation=(
                "More than 40% of the audio consists of near-silence frames. "
                "This may indicate padding, editing, or a recording with long pauses. "
                "Not conclusive of manipulation."
            ),
            detection_method="RMS silence detection (NumPy)",
            limitations="Threshold-based; may flag legitimate recordings.",
        ))

    # ── Abrupt amplitude changes ─────────────────────────────────────────────
    frame_rms = np.array([np.sqrt(np.mean(f ** 2)) for f in frames if len(f) == frame_size])
    if len(frame_rms) > 2:
        diffs = np.abs(np.diff(frame_rms))
        mean_diff = float(np.mean(diffs))
        max_diff = float(np.max(diffs))
        suspicious_jumps = int(np.sum(diffs > mean_diff * 5))

        if suspicious_jumps > 0:
            findings.append(ForensicFinding(
                title="Abrupt Amplitude Transitions Detected",
                category="Audio Signal Analysis",
                severity="Medium",
                result_type="suspicious",
                evidence=(
                    f"{suspicious_jumps} abrupt transition(s) detected. "
                    f"Mean amplitude change: {mean_diff:.4f}, Max: {max_diff:.4f}"
                ),
                explanation=(
                    "One or more abrupt amplitude transitions were detected. "
                    "These may indicate audio splicing, concatenation, or glitches. "
                    "They may also result from natural audio content (applause, percussion)."
                ),
                detection_method="Frame-level RMS diff analysis (NumPy)",
                limitations=(
                    "Heuristic check. Natural audio can contain legitimate abrupt changes."
                ),
            ))

    # ── Generate waveform plot ───────────────────────────────────────────────
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        fig, ax = plt.subplots(figsize=(10, 3), facecolor="#0d1117")
        ax.set_facecolor("#0d1117")
        time_axis = np.linspace(0, duration_s, len(mono))
        ax.plot(time_axis, mono, color="#00d4ff", linewidth=0.5, alpha=0.85)
        ax.set_xlabel("Time (s)", color="#8b949e")
        ax.set_ylabel("Amplitude", color="#8b949e")
        ax.set_title("Waveform", color="#c9d1d9")
        ax.tick_params(colors="#8b949e")
        for spine in ax.spines.values():
            spine.set_edgecolor("#30363d")
        fig.tight_layout()
        wp = plots_dir / f"waveform_{file_id}.png"
        fig.savefig(str(wp), dpi=100, bbox_inches="tight")
        plt.close(fig)
        waveform_path = str(wp)
    except Exception:
        pass

    # ── Generate spectrogram ─────────────────────────────────────────────────
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        fig, ax = plt.subplots(figsize=(10, 4), facecolor="#0d1117")
        ax.set_facecolor("#0d1117")
        n_samples = len(mono)
        chunk = min(n_samples, sr * 60)  # limit to first 60 seconds
        segment = mono[:chunk]

        ax.specgram(segment, Fs=sr, cmap="plasma", NFFT=512, noverlap=256)
        ax.set_xlabel("Time (s)", color="#8b949e")
        ax.set_ylabel("Frequency (Hz)", color="#8b949e")
        ax.set_title("Spectrogram", color="#c9d1d9")
        ax.tick_params(colors="#8b949e")
        for spine in ax.spines.values():
            spine.set_edgecolor("#30363d")
        fig.tight_layout()
        sp = plots_dir / f"spectrogram_{file_id}.png"
        fig.savefig(str(sp), dpi=100, bbox_inches="tight")
        plt.close(fig)
        spectrogram_path = str(sp)
    except Exception:
        pass

    return findings, waveform_path, spectrogram_path


def _build_summary(findings: list, metadata: dict) -> str:
    high = [f for f in findings if f.severity == "High"]
    medium = [f for f in findings if f.severity == "Medium"]
    if high:
        return f"High-severity audio indicators detected ({len(high)} findings)."
    if medium:
        return f"Medium-severity audio indicators detected ({len(medium)} findings)."
    return "No significant audio anomalies detected. Signal analysis completed."
