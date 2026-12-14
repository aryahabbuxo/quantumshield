"""
presets.py — network presets (owner: B). ONE source of truth for the whole project.

Phase 3 (task B1): every bandwidth, delay (RTT) and loss value below has a citation in
PRESET_SOURCES, right next to the value. The citation says WHAT KIND of evidence it is:

  measured    a figure measured and published by TRAI, Opensignal or Ookla for India
  regulatory  a limit set by TRAI QoS Regulations 2024 (a ceiling, not an average)
  standard    a figure from a standards body or a standard reference text (3GPP/IETF/EDGE books)
  derived     computed from measured/standard figures (the derivation is written in `note`)
  assumption  no published figure found: kept as a modelling choice and labelled as such

IMPORTANT modelling notes (state them in the paper):
  * The model has ONE bandwidth per link and uses it in both directions. Published "download"
    medians are higher than uplink medians, so Urban 5G is an upper-end throughput for the
    device->gateway direction. For 5G and 4G the handshake (<= ~15 KB) takes only a few
    milliseconds even at 15 Mbps, so results are dominated by RTT and loss, not bandwidth.
  * TRAI latency is the 50th percentile of a drive-test "latency" measurement; we use it as RTT.
  * Packet loss figures come from TRAI drive-test ping tests (all-technology "auto" mode).

| Preset            | Bandwidth | RTT    | Loss  | MTU  | Jitter  | Scenario                         |
|-------------------|-----------|--------|-------|------|---------|----------------------------------|
| Urban 5G          | 176 Mbps  | 20 ms  | 0.4 % | 1500 | 5 ms    | Bangalore city chargers / solar  |
| Highway 4G        | 15 Mbps   | 60 ms  | 1 %   | 1500 | 13.5 ms | Bangalore-Mysore EV corridor     |
| Rural 2G (lossy)  | 100 kbps  | 300 ms | 5 %   | 576  | 80 ms   | rural solar pumps / microgrids   |
| Backhaul fibre    | 1 Gbps    | 2 ms   | 0 %   | 1500 | 0       | gateway -> grid operator         |

Regenerate the full table (values come from this file, never typed by hand):
    python -m backend.network.export_presets
"""
from dataclasses import dataclass

from .model import NetworkConfig


@dataclass(frozen=True)
class Source:
    kind: str          # measured | regulatory | standard | derived | assumption
    confidence: str    # primary = number read in the original document; secondary = read in a
                       # news/aggregator article that quotes the original; assumption = none
    citation: str      # who published it, what, when
    url: str           # link to open and check (empty only for kind == "assumption")
    note: str = ""     # how the model value was chosen from the source


# ---------------------------------------------------------------- source links ---
TRAI_QOS_REG_2024 = "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2040889"
TRAI_QPIR_MAR2026 = "https://www.trai.gov.in/sites/default/files/2026-03/QPIR_03032026_0.pdf"
TRAI_QPIR_SEP2025 = "https://www.trai.gov.in/sites/default/files/2025-09/QPIR_03092025.pdf"
TRAI_IDT_MH_JAN2025 = "https://www.trai.gov.in/sites/default/files/2025-01/IDT_Report_MH_10012025_0.pdf"
TRAI_IDT_GJ_RJ_HR_MAR2025 = "https://trai.gov.in/sites/default/files/2025-03/Gujarat_Rajasthan_Haryana_05032025.pdf"
TRAI_IDT_UPE_SEP2025 = "https://www.trai.gov.in/sites/default/files/2025-09/IDT_UPEast_15092025.pdf"
TRAI_IDT_RJ_NOV2025 = "http://www.trai.gov.in/sites/default/files/2025-12/IDT_Rajasthan_28112025.pdf"
TRAI_IDT_ASSAM_APR2026 = "https://www.trai.gov.in/sites/default/files/2026-07/IDT_Assam_03072026.pdf"
TRAI_IDT_NH148_MAY2026 = "https://www.trai.gov.in/sites/default/files/2026-06/IDT_24062026.pdf"
TRAI_PR77_2026 = "https://trai.gov.in/sites/default/files/2026-06/PR_No.77of2026.pdf"
OPENSIGNAL_IN_NOV2026 = "https://insights.opensignal.com/reports/2026/11/india/mobile-network-experience"
OPENSIGNAL_IN_NOV2026_NEWS = ("https://www.communicationstoday.co.in/jio-tops-reliability-and-download-speeds-"
                              "airtel-leads-5g-availability-opensignal/")
TELECOMLEAD_NH148 = ("https://telecomlead.com/4g-lte/trai-drive-test-reliance-jio-tops-mobile-network-performance-"
                     "on-rajasthans-nh-148-airtel-delivers-strong-competition-126425")
OOKLA_IN_4G_2023 = "https://statista.com/statistics/1496635/india-median-5g-and-4g-performance"
RYSAVY_2006 = "https://www.ti.com/pdfs/wtbu/2006_Rysavy_Data_Paper_FINAL_09.12.06.pdf"
SAUTER_GSM_LTE = ("https://moodle.insa-lyon.fr/pluginfile.php/51400/mod_resource/content/1/"
                  "Martin%20Sauter-From%20GSM%20to%20LTE-Advanced_2e.pdf")
RFC_791 = "https://www.rfc-editor.org/rfc/rfc791"
RFC_894 = "https://www.rfc-editor.org/rfc/rfc894"

# ------------------------------------------------------------------- presets ---
URBAN_5G = NetworkConfig("Urban 5G", bandwidth_bps=176e6, rtt_s=0.020, loss_rate=0.004,
                         mtu=1500, jitter_s=0.005)
HIGHWAY_4G = NetworkConfig("Highway 4G", bandwidth_bps=15e6, rtt_s=0.060, loss_rate=0.01,
                           mtu=1500, jitter_s=0.0135)
RURAL_2G = NetworkConfig("Rural 2G (lossy)", bandwidth_bps=100e3, rtt_s=0.300, loss_rate=0.05,
                         mtu=576, jitter_s=0.080)
BACKHAUL_FIBRE = NetworkConfig("Backhaul fibre", bandwidth_bps=1e9, rtt_s=0.002, loss_rate=0.0)

# ------------------------------------------------------ citation for every value ---
# key = preset key (same keys as PRESETS), then the field name of NetworkConfig.
PRESET_SOURCES: dict[str, dict[str, Source]] = {
    "urban_5g": {
        "bandwidth_bps": Source(
            "measured", "primary",
            "Opensignal, India Mobile Network Experience Report, Nov 2026 (data Jul 01 - Sep 28, 2026): "
            "5G download speed Jio 203.5 Mbps, Airtel 176.4 Mbps, Vi 141.5 Mbps",
            OPENSIGNAL_IN_NOV2026,
            "Second-placed operator (Airtel 176.4 Mbps), read in the original report. Also quoted by: "
            + OPENSIGNAL_IN_NOV2026_NEWS + ". Download figure; uplink is lower (5G upload 13.6-16.5 Mbps)."),
        "rtt_s": Source(
            "measured", "primary",
            "TRAI Independent Drive Test reports, 50th-percentile latency 11.7-26.5 ms for Jio/Airtel/Vi "
            "(Gujarat-Rajasthan-Haryana Mar 2025: Jio 22.5, Vi 26.45; UP East Sep 2025: Jio 11.70, Airtel 15.55; "
            "Rajasthan Nov 2025: Airtel 22.44, Jio 23.46)",
            TRAI_IDT_GJ_RJ_HR_MAR2025,
            "Also: " + TRAI_IDT_UPE_SEP2025 + " and " + TRAI_IDT_RJ_NOV2025
            + ". Regulatory ceiling for 4G/5G latency is 75 ms (" + TRAI_QPIR_MAR2026 + ")."),
        "loss_rate": Source(
            "measured", "primary",
            "TRAI IDT Maharashtra, Jan 2025: data-test ping packet loss for Airtel/Jio/Vi between 0.0 % and 1.0 % "
            "(values 1.00, 0.40, 0.00 | 0.60, 0.40, 0.00 | 0.50, 0.20, 0.40); median 0.4 %",
            TRAI_IDT_MH_JAN2025,
            "Median of the nine private-operator values. Regulatory ceiling: uplink and downlink packet drop "
            "rate <= 2 % (" + TRAI_QPIR_MAR2026 + "). All-technology auto mode, so slightly pessimistic "
            "for a pure 5G link."),
        "mtu": Source("standard", "primary",
                      "Ethernet MTU 1500 B (RFC 894); the usual IP MTU on LTE/5G bearers.", RFC_894),
        "jitter_s": Source(
            "measured", "primary",
            "TRAI IDT Maharashtra, Jan 2025: RTP jitter (4G/5G) Airtel 4.38-5.49 ms, Jio 8.52-8.54 ms, "
            "Vi 3.86-4.69 ms",
            TRAI_IDT_MH_JAN2025,
            "Rounded to 5 ms. Regulatory ceiling: jitter < 50 ms on 4G/5G (TRAI QoS Regulations 2024)."),
    },
    "highway_4g": {
        "bandwidth_bps": Source(
            "measured", "primary",
            "TRAI Press Release 77/2026 (IDT on NH-148 Manoharpur-Dausa, May 2026), Annexure d(i): "
            "'Typical Download throughput declared by TSP' RJIL 15.00 and VIL 15.00 Mbps (Airtel 1.14, BSNL 5.00); "
            "measured averages on the route 3.99-247.01 Mbps",
            TRAI_PR77_2026,
            "15 Mbps = the declared typical figure of two of the four operators, read in TRAI's own press release. "
            "The full IDT report (" + TRAI_IDT_NH148_MAY2026 + ") gives the measured averages but not the declared "
            "figures. Ookla median India 4G download 18.93 Mbps (Q4 2023): " + OOKLA_IN_4G_2023),
        "rtt_s": Source(
            "measured", "primary",
            "TRAI IDT Assam, Apr 2026: 50th-percentile latency 48.5-58.8 ms for the four operators; "
            "Gujarat-Rajasthan-Haryana Mar 2025: BSNL 54 ms",
            TRAI_IDT_ASSAM_APR2026,
            "Rounded up to 60 ms. Regulatory ceiling for 4G/5G latency: 75 ms (" + TRAI_QPIR_MAR2026 + "). "
            "Also: " + TRAI_IDT_GJ_RJ_HR_MAR2025),
        "loss_rate": Source(
            "regulatory", "primary",
            "TRAI QoS Regulations 2024 (06 of 2024): uplink/downlink packet drop rate for 4G/5G <= 2 %, broadband "
            "packet drop rate <= 3 %; measured private-operator ping loss in TRAI IDT is 0.0-1.0 %",
            TRAI_QPIR_MAR2026,
            "1 % = upper end of what Jio/Airtel/Vi measured in the drive test (" + TRAI_IDT_MH_JAN2025
            + ") and half the regulatory ceiling. Regulation announced at " + TRAI_QOS_REG_2024),
        "mtu": Source("standard", "primary", "Ethernet MTU 1500 B (RFC 894).", RFC_894),
        "jitter_s": Source(
            "measured", "primary",
            "TRAI IDT Maharashtra, Jan 2025: highest 4G/5G RTP jitter among the four operators, 13.51 ms (BSNL)",
            TRAI_IDT_MH_JAN2025,
            "Weakest-coverage operator used for the highway case. Regulatory ceiling < 50 ms."),
    },
    "rural_2g": {
        "bandwidth_bps": Source(
            "derived", "primary",
            "EDGE user-achievable rate about 50 kbps per timeslot, GPRS about 10 kbps per timeslot (Rysavy 2006); "
            "operational EDGE 150-250 kbit/s per user (Sauter)",
            RYSAVY_2006,
            "100 kbps = 2 EDGE timeslots x ~50 kbps (weak-signal rural cell, uplink-limited). Between GPRS "
            "(~40 kbps with 4 slots) and good EDGE (~200 kbps with 4 slots). Also: " + SAUTER_GSM_LTE),
        "rtt_s": Source(
            "standard", "primary",
            "EDGE round-trip time: 500-600 ms originally, about 300 ms after 3GPP Release 4 (Rysavy 2006); "
            "180-250 ms in current EDGE networks (Sauter, From GSM to LTE-Advanced)",
            RYSAVY_2006,
            "300 ms = the Release-4 EDGE figure. Also: " + SAUTER_GSM_LTE),
        "loss_rate": Source(
            "measured", "primary",
            "TRAI IDT Maharashtra, Jan 2025: BSNL (weakest operator) downlink packet loss 4.74-6.78 %, ping loss "
            "7.2-8.1 %; regulatory ceiling 2 % (TRAI QoS Regulations 2024)",
            TRAI_IDT_MH_JAN2025,
            "5 % = stress case at the low end of the weakest operator's measured loss, 2.5x the regulatory "
            "ceiling. Ceiling source: " + TRAI_QPIR_MAR2026),
        "mtu": Source("standard", "primary",
                      "RFC 791 section 3.1: every host must accept datagrams of 576 bytes; the classic conservative "
                      "MTU for constrained links.", RFC_791),
        "jitter_s": Source(
            "assumption", "assumption",
            "No published India 2G jitter figure found. Kept as a modelling assumption.", "",
            "80 ms. Test sensitivity (e.g. 40 and 160 ms) before claiming results depend on it."),
    },
    "backhaul_fibre": {
        "bandwidth_bps": Source(
            "assumption", "assumption",
            "Gateway -> grid operator is a dedicated link; no public figure applies. 1 Gbps is a modelling choice.", "",
            "Reference only: Ookla India median FIXED broadband 60.85 Mbps (Mar 2026) is the consumer figure."),
        "rtt_s": Source(
            "regulatory", "primary",
            "TRAI QoS Regulations 2024: wireline broadband latency <= 50 ms (ceiling).", TRAI_QPIR_SEP2025,
            "2 ms is a modelling choice for a short metro leased line, far below the 50 ms ceiling. "
            "It does not change comparisons: backhaul time is the same for every configuration."),
        "loss_rate": Source(
            "regulatory", "primary",
            "TRAI QoS Regulations 2024: wireline broadband packet drop rate <= 1 % (ceiling).", TRAI_QPIR_SEP2025,
            "0 % = lossless dedicated link (modelling choice)."),
    },
}

# names kept for the experiments code
PRESET_5G, PRESET_4G, PRESET_2G = URBAN_5G, HIGHWAY_4G, RURAL_2G
ALL_PRESETS = [URBAN_5G, HIGHWAY_4G, RURAL_2G]
PRESETS = {"urban_5g": URBAN_5G, "highway_4g": HIGHWAY_4G, "rural_2g": RURAL_2G}
SOURCED_PRESETS = {**PRESETS, "backhaul_fibre": BACKHAUL_FIBRE}


def get_preset(name: str) -> NetworkConfig:
    """Accepts 'urban_5g', 'Urban 5G', 'rural-2g', ..."""
    key = name.strip().lower().replace("(lossy)", "").strip().replace(" ", "_").replace("-", "_")
    if key not in PRESETS:
        raise KeyError(f"Unknown preset {name!r}. Choose from {sorted(PRESETS)}")
    return PRESETS[key]
