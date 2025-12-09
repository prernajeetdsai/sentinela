import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

import streamlit as st
import json
import pandas as pd
from datetime import datetime, timedelta
import plotly.graph_objects as go
import plotly.express as px
from pathlib import Path
import tempfile
import time
from sentinel import Sentinela
import base64
from io import BytesIO

try:
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch, cm
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, Image, PageBreak, Preformatted
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
    from reportlab.pdfgen import canvas
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

# ============================================================================
# PAGE CONFIGURATION
# ============================================================================

st.set_page_config(
    page_title="Sentinela - Advanced Fraud Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ============================================================================
# PROFESSIONAL STYLING
# ============================================================================

st.markdown("""
<style>
    .main {
        padding: 1.5rem;
        background: linear-gradient(135deg, #0a0e27 0%, #1a1f3a 100%);
        color: #e8eaed;
    }
    
    h1 {
        color: #00d4ff;
        font-weight: 700;
        font-size: 2.8rem;
        margin-bottom: 0.3rem;
        text-shadow: 0 0 25px rgba(0, 212, 255, 0.4);
    }
    
    h2, h3 {
        color: #4dd0e1;
        font-weight: 600;
    }
    
    .header-subtitle {
        color: #b0bec5;
        font-size: 1.15rem;
        margin-bottom: 1.5rem;
        font-weight: 500;
    }
    
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        background-color: rgba(255, 255, 255, 0.05);
        padding: 0.5rem;
        border-radius: 10px;
    }
    
    .stTabs [data-baseweb="tab"] {
        background-color: transparent;
        color: #b0bec5;
        border-radius: 6px;
        padding: 0.6rem 1.2rem;
    }
    
    .stTabs [aria-selected="true"] {
        background-color: rgba(0, 212, 255, 0.15);
        color: #00d4ff;
    }
    
    .decision-approved {
        background: linear-gradient(135deg, #1b5e20 0%, #2e7d32 100%);
        color: #c8e6c9;
        padding: 1.5rem;
        border-radius: 12px;
        border-left: 6px solid #66bb6a;
        font-weight: 700;
        font-size: 1.4rem;
        box-shadow: 0 8px 24px rgba(76, 175, 80, 0.25);
        margin: 1.5rem 0;
    }
    
    .decision-rejected {
        background: linear-gradient(135deg, #b71c1c 0%, #c62828 100%);
        color: #ffcdd2;
        padding: 1.5rem;
        border-radius: 12px;
        border-left: 6px solid #ef5350;
        font-weight: 700;
        font-size: 1.4rem;
        box-shadow: 0 8px 24px rgba(244, 67, 54, 0.25);
        margin: 1.5rem 0;
    }
    
    .decision-review {
        background: linear-gradient(135deg, #e65100 0%, #f57c00 100%);
        color: #ffe0b2;
        padding: 1.5rem;
        border-radius: 12px;
        border-left: 6px solid #ffa726;
        font-weight: 700;
        font-size: 1.4rem;
        box-shadow: 0 8px 24px rgba(255, 152, 0, 0.25);
        margin: 1.5rem 0;
    }
    
    .metric-card {
        background: linear-gradient(135deg, rgba(0, 212, 255, 0.1) 0%, rgba(77, 208, 225, 0.05) 100%);
        padding: 1.5rem;
        border-radius: 12px;
        border: 1px solid rgba(0, 212, 255, 0.3);
        box-shadow: 0 4px 15px rgba(0, 212, 255, 0.1);
    }
    
    .reason-box {
        background: rgba(100, 150, 200, 0.15);
        border-left: 4px solid #00d4ff;
        padding: 1rem;
        border-radius: 8px;
        margin: 0.5rem 0;
        font-size: 0.95rem;
        line-height: 1.5;
    }
    
    .risk-factor-high {
        background: rgba(255, 100, 100, 0.1);
        border-left: 3px solid #ff6464;
        padding: 0.8rem;
        margin: 0.4rem 0;
        border-radius: 6px;
        font-size: 0.9rem;
    }
    
    .risk-factor-medium {
        background: rgba(255, 193, 7, 0.1);
        border-left: 3px solid #ffc107;
        padding: 0.8rem;
        margin: 0.4rem 0;
        border-radius: 6px;
        font-size: 0.9rem;
    }
    
    .risk-factor-low {
        background: rgba(100, 200, 100, 0.1);
        border-left: 3px solid #66bb6a;
        padding: 0.8rem;
        margin: 0.4rem 0;
        border-radius: 6px;
        font-size: 0.9rem;
    }
    
    .synthetic-badge {
        display: inline-block;
        background: rgba(156, 39, 176, 0.3);
        border: 1px solid #9c27b0;
        color: #ce93d8;
        padding: 0.25rem 0.75rem;
        border-radius: 20px;
        font-size: 0.85rem;
        margin-left: 0.5rem;
        font-weight: 600;
    }
    
    .error-box {
        background: rgba(255, 87, 34, 0.15);
        border-left: 4px solid #ff5722;
        padding: 1rem;
        border-radius: 8px;
        margin: 1rem 0;
        color: #ffccbc;
    }
    
    .plain-text-explanation {
        background: rgba(200, 200, 200, 0.05);
        border-left: 4px solid #b0bec5;
        padding: 1.2rem;
        border-radius: 8px;
        margin: 0.8rem 0;
        font-size: 0.98rem;
        line-height: 1.7;
        color: #e8eaed;
    }
    
    .technical-section {
        background: rgba(30, 30, 60, 0.5);
        padding: 1.2rem;
        border-radius: 8px;
        margin: 0.8rem 0;
        border: 1px solid rgba(100, 150, 200, 0.2);
    }
</style>
""", unsafe_allow_html=True)

# ============================================================================
# SIDEBAR CONFIGURATION
# ============================================================================

st.sidebar.title("🛡️ Sentinela")
st.sidebar.markdown("*Enterprise-Grade Receipt Fraud Detection*")
st.sidebar.markdown("---")

api_key = st.sidebar.text_input("🔑 Gemini API Key", type="password", help="Enter your Google Gemini API key")

if api_key:
    st.sidebar.success("✅ API Connected")
else:
    st.sidebar.warning("⚠️ API Key Required")

st.sidebar.markdown("### 🤖 Model Configuration")
model_option = st.sidebar.selectbox(
    "Select Gemini Model",
    [
        "gemini-2.0-flash",
        "gemini-2.0-flash-lite",
        "gemini-2.5-flash",
        "gemini-2.5-flash-lite",
        "gemini-2.5-pro",
        "gemini-1.5-flash",
        "gemini-1.5-pro"
    ],
    index=0,
    help="Choose the Gemini model to use for receipt analysis."
)

st.sidebar.info(f"""
**Selected Model:** `{model_option}`

**Model Guidelines:**
- 🚀 **Flash**: Fast, low cost, best for receipts
- 🧠 **Pro**: More accurate, higher cost
- ⚡ **Flash-lite**: Fastest, cheapest option
""")

if "selected_model" not in st.session_state:
    st.session_state.selected_model = model_option
else:
    st.session_state.selected_model = model_option

st.sidebar.markdown("---")

st.sidebar.markdown("""
### 🎯 System Capabilities
- ⚡ Real-time fraud detection
- 🔬 Advanced forensic analysis
- 🤖 AI-powered extraction
- 🎯 LLM/Synthetic receipt support
- 📋 Duplicate detection
- 📊 Vendor risk profiling
- 🚨 Automated alerts
- 📈 Advanced analytics
- 📋 Audit trails
- 🔒 Security controls
- 📦 Batch processing
""")

st.sidebar.markdown("---")

user_role = st.sidebar.selectbox("👤 User Role", ["Analyst", "Manager", "Admin"], help="Select your role")
st.sidebar.info(f"ℹ️ Logged in as: **{user_role}**")

st.sidebar.markdown("---")

if st.sidebar.button("📊 Refresh Stats"):
    st.rerun()

st.sidebar.markdown("---")
st.sidebar.info("🚀 Enhanced to handle AI-generated and synthetic receipts")

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

@st.cache_resource
def load_system(api_key, model_name):
    """Load fraud detection system with selected model (cached)"""
    return Sentinela(api_key=api_key, model_name=model_name)

def create_risk_gauge(risk_score, key_suffix):
    """Create interactive risk gauge visualization"""
    fig = go.Figure(go.Indicator(
        mode="gauge+number+delta",
        value=risk_score * 100,
        domain={'x': [0, 1], 'y': [0, 1]},
        title={'text': "Fraud Risk Score (%)"},
        delta={'reference': 50},
        gauge={
            'axis': {'range': [None, 100]},
            'bar': {'color': "darkblue"},
            'steps': [
                {'range': [0, 33], 'color': "rgba(102, 187, 106, 0.3)"},
                {'range': [33, 66], 'color': "rgba(255, 167, 38, 0.3)"},
                {'range': [66, 100], 'color': "rgba(239, 83, 80, 0.3)"}
            ],
            'threshold': {
                'line': {'color': "red", 'width': 4},
                'thickness': 0.75,
                'value': 90
            }
        }
    ))
    fig.update_layout(height=300, template="plotly_dark", margin=dict(l=0, r=0, t=30, b=0))
    return fig

def format_analysis_explanation(explanation: dict, is_synthetic: bool) -> str:
    """Format technical analysis into plain English explanation for business users"""
    
    risk_summary = explanation.get('risk_summary', 'Analysis Complete')
    top_factors = explanation.get('top_factors', [])
    
    explanation_text = f"""
**Overall Assessment:**
{risk_summary}

**Key Findings:**
"""
    
    factor_descriptions = {
        'tamper_score': (
            'Image Quality & Authenticity Concerns',
            'The system analyzed the receipt image for signs of editing or modification. The presence of suspicious compression patterns, inconsistent pixel distributions, or digital alterations suggests this receipt image may have been edited after the original transaction was completed.'
        ),
        'low_confidence': (
            'Data Extraction Clarity Issues',
            'The artificial intelligence had difficulty clearly reading all the text and numbers on the receipt. This could be caused by poor image quality, blurry text, unusual fonts, lighting problems, or non-standard receipt formatting that made it harder to extract accurate data.'
        ),
        'duplicate': (
            'Resubmission Alert - Duplicate Detected',
            'This receipt appears to match a previously submitted receipt in the system. The file fingerprint or content matches a prior submission, indicating the same receipt is being submitted multiple times for reimbursement or approval.'
        ),
        'high_amount': (
            'Unusual Transaction Value',
            'The transaction amount is significantly higher than typical purchases and exceeds normal spending patterns. This elevated amount warrants additional scrutiny to ensure legitimacy.'
        ),
        'round_number': (
            'Suspiciously Round Amount',
            'The transaction total is an unusually round number (for example, exactly ₹5000 or ₹10000), which is statistically uncommon in real retail transactions. Genuine receipts typically have varied amounts due to tax calculations and specific item pricing.'
        ),
        'vendor_risk': (
            'Vendor Risk History',
            'This vendor has a documented history of fraudulent activity based on analysis of previous receipt submissions. Multiple receipts from this vendor have been flagged as suspicious or rejected, suggesting a pattern of risk.'
        ),
        'amount_deviation': (
            'Amount Unusual for This Vendor',
            'The transaction amount is significantly higher than the typical transaction values for this specific vendor. Based on historical data, this vendor usually processes smaller purchases, making this large transaction an outlier.'
        ),
        'synthetic_image': (
            'AI-Generated Receipt Detected',
            'The receipt appears to have been created using artificial intelligence, design software (like Photoshop), or a receipt generator rather than being a genuine photograph of an actual receipt. This requires additional verification and approval.'
        ),
        'unusual_time': (
            'Timing Concern - Unusual Transaction Hour',
            'The receipt timestamp indicates a transaction at an unusual time of day when the vendor is typically closed or has reduced operations. This may warrant clarification about when and where the transaction actually occurred.'
        )
    }
    
    for factor_name, factor_score in top_factors[:3]:
        if factor_name in factor_descriptions:
            title, description = factor_descriptions[factor_name]
            confidence = f"{factor_score * 100:.0f}%" if isinstance(factor_score, float) else "High"
            explanation_text += f"\n• **{title}** (Confidence: {confidence})\n  {description}\n"
        else:
            explanation_text += f"\n• **{factor_name.replace('_', ' ').title()}** ({factor_score * 100:.0f}%)\n"
    
    if is_synthetic:
        explanation_text += "\n⚠️ **Important Note:** This receipt was identified as AI-generated or synthetically created. Additional verification is strongly recommended before approval. Contact the employee to provide original receipt or clarification."
    
    return explanation_text

def generate_pdf_report(result, sentinel, filename):
    """Generate comprehensive, professional PDF report for enterprise use"""
    if not PDF_AVAILABLE:
        return None
    
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
        
        buffer = BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=0.8*cm,
            leftMargin=0.8*cm,
            topMargin=1*cm,
            bottomMargin=0.8*cm,
            title="Sentinela Fraud Detection Report"
        )
        
        story = []
        styles = getSampleStyleSheet()
        
        # Custom styles
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=18,
            textColor=colors.HexColor('#00d4ff'),
            spaceAfter=8,
            spaceBefore=6,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        )
        
        heading_style = ParagraphStyle(
            'CustomHeading',
            parent=styles['Heading2'],
            fontSize=12,
            textColor=colors.HexColor('#4dd0e1'),
            spaceAfter=6,
            spaceBefore=6,
            fontName='Helvetica-Bold'
        )
        
        normal_style = ParagraphStyle(
            'CustomNormal',
            parent=styles['Normal'],
            fontSize=9,
            textColor=colors.HexColor('#333333'),
            spaceAfter=4,
            leading=11,
            alignment=TA_JUSTIFY
        )
        
        # Extract data safely
        summary = result.get('summary', {})
        explanation = result.get('explanation', {})
        decision = result.get('final_decision', 'UNKNOWN')
        risk_score = summary.get('final_fraud_probability', 0)
        
        # PAGE 1: HEADER & EXECUTIVE SUMMARY
        story.append(Paragraph("🛡️ SENTINELA FRAUD DETECTION REPORT", title_style))
        story.append(Paragraph("Enterprise Receipt Verification System - Comprehensive Analysis Report", styles['Normal']))
        story.append(Spacer(1, 0.2*cm))
        
        # Decision box
        decision_colors = {
            'APPROVED': ('#1b5e20', 'SAFE TO PROCESS', 'Receipt Verified - All Security Checks Passed'),
            'REJECTED': ('#b71c1c', 'DO NOT PROCESS', 'Fraudulent Activity Detected - Escalate to Fraud Team'),
            'ESCALATE': ('#e65100', 'REQUIRES REVIEW', 'Manual Verification Required - Further Investigation Needed')
        }
        
        bg_color, decision_badge, decision_detail = decision_colors.get(decision, ('#666666', 'UNKNOWN', 'Status Unknown'))
        
        decision_table = Table(
            [[f"DECISION: {decision_badge}", decision_detail]],
            colWidths=[2.5*cm, 5.5*cm]
        )
        decision_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor(bg_color)),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.white),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('PADDING', (0, 0), (-1, -1), 0.4*cm),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(decision_table)
        story.append(Spacer(1, 0.2*cm))
        
        # KEY METRICS TABLE
        story.append(Paragraph("KEY METRICS & FINDINGS", heading_style))
        
        metrics_data = [
            ['Metric', 'Value'],
            ['Fraud Risk Score', f"{risk_score:.1%}"],
            ['Vendor Name', summary.get('vendor', 'Unknown')[:30]],
            ['Transaction Amount', f"₹{summary.get('total_amount', 0):,.2f}"],
            ['Processing Duration', f"{summary.get('processing_time', 0):.2f} seconds"],
            ['Data Extraction Confidence', f"{result.get('layers', {}).get('extraction', {}).get('confidence', 0):.0%}"],
            ['Receipt Type Classification', summary.get('image_type', 'Unknown').upper()],
            ['Vendor Risk Classification', summary.get('vendor_risk_level', 'UNKNOWN')],
            ['Analysis Timestamp', datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")],
        ]
        
        metrics_table = Table(metrics_data, colWidths=[3.5*cm, 4.5*cm])
        metrics_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#00d4ff')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
            ('PADDING', (0, 0), (-1, 0), 0.3*cm),
            ('PADDING', (0, 1), (-1, -1), 0.25*cm),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f5f5f5')),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f5f5f5')])
        ]))
        story.append(metrics_table)
        story.append(Spacer(1, 0.3*cm))
        
        # ANALYSIS SUMMARY
        story.append(Paragraph("EXECUTIVE SUMMARY", heading_style))
        
        if explanation.get('risk_summary'):
            summary_text = explanation['risk_summary']
            story.append(Paragraph(summary_text, normal_style))
        story.append(Spacer(1, 0.2*cm))
        
        # IMAGE FORENSICS
        forensic = result.get('layers', {}).get('forensic', {})
        if forensic:
            story.append(Paragraph("Image Forensics Analysis (Error Level Analysis)", heading_style))
            forensic_text = (
                f"<b>Authenticity Score:</b> {forensic.get('overall_score', 0):.1%} | "
                f"<b>Status:</b> {forensic.get('status', 'Unknown').title()} | "
                f"<b>Analysis Method:</b> {forensic.get('method', 'Unknown')}"
            )
            story.append(Paragraph(forensic_text, normal_style))
            story.append(Spacer(1, 0.15*cm))
        
        # COMPLIANCE STATUS
        compliance = result.get('layers', {}).get('compliance', {})
        story.append(Paragraph("Compliance & Regulatory Assessment", heading_style))
        violations = compliance.get('violations', [])
        if violations:
            violation_text = f"<b>⚠️ Identified Violations ({len(violations)}):</b><br/>"
            for v in violations[:5]:
                violation_text += f"• {v}<br/>"
            story.append(Paragraph(violation_text, normal_style))
        else:
            story.append(Paragraph("✓ All compliance checks passed successfully. No regulatory violations detected.", normal_style))
        
        story.append(Spacer(1, 0.2*cm))
        
        # PAGE 2: DETAILED ANALYSIS
        story.append(PageBreak())
        story.append(Paragraph("DETAILED TECHNICAL ANALYSIS", heading_style))
        story.append(Spacer(1, 0.1*cm))
        
        # ANOMALIES DETECTED
        anomalies = result.get('layers', {}).get('anomalies', [])
        if anomalies:
            story.append(Paragraph("Detected Anomalies & Unusual Patterns", heading_style))
            anomaly_text = ""
            for idx, anom in enumerate(anomalies[:8], 1):
                severity = anom.get('severity', 'low').upper()
                message = anom.get('message', 'Unknown')
                severity_symbol = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "⚪")
                anomaly_text += f"{severity_symbol} <b>[{severity}]</b> {message}<br/>"
            story.append(Paragraph(anomaly_text, normal_style))
            story.append(Spacer(1, 0.15*cm))
        
        # EXTRACTION DETAILS
        extraction = result.get('layers', {}).get('extraction', {})
        if extraction:
            story.append(Paragraph("Extracted Receipt Data Summary", heading_style))
            extraction_text = (
                f"<b>Vendor:</b> {extraction.get('vendor', 'N/A')}<br/>"
                f"<b>Transaction Date:</b> {extraction.get('date', 'N/A')}<br/>"
                f"<b>Total Amount:</b> ₹{extraction.get('total', 0):.2f}<br/>"
                f"<b>Line Items Detected:</b> {len(extraction.get('line_items', []))} items<br/>"
                f"<b>Extraction Quality:</b> {extraction.get('confidence', 0):.0%} confidence"
            )
            story.append(Paragraph(extraction_text, normal_style))
            story.append(Spacer(1, 0.15*cm))
        
        # ML PREDICTION DETAILS
        prediction = result.get('model_prediction', {})
        if prediction:
            story.append(Paragraph("Machine Learning Fraud Prediction Results", heading_style))
            prediction_text = (
                f"<b>Fraud Probability:</b> {prediction.get('fraud_probability', 0):.1%}<br/>"
                f"<b>Base Model Score:</b> {prediction.get('base_score', 0):.1%}<br/>"
                f"<b>Vendor Risk Adjustment:</b> {prediction.get('vendor_adjustment', 0):.1%}<br/>"
                f"<b>Image Type:</b> {'AI-Generated/Synthetic' if prediction.get('is_synthetic') else 'Genuine Photograph'}"
            )
            story.append(Paragraph(prediction_text, normal_style))
            story.append(Spacer(1, 0.15*cm))
        
        # RECOMMENDATION
        story.append(Spacer(1, 0.2*cm))
        story.append(Paragraph("RECOMMENDATION & ACTION ITEMS", heading_style))
        
        recommendation_map = {
            'APPROVED': 'This receipt has successfully passed all security, compliance, and fraud detection checks. It is SAFE TO PROCESS for reimbursement, approval, or accounting entry. No further verification required unless specified by internal policies.',
            'REJECTED': 'This receipt shows clear and concerning signs of fraud, tampering, or suspicious activity. It should be REJECTED and NOT PROCESSED. Recommend escalating to the fraud investigation team and potentially initiating disciplinary procedures if applicable.',
            'ESCALATE': 'This receipt requires MANUAL REVIEW by a qualified compliance analyst or manager. Additional verification, supporting documentation, or employee clarification may be needed before final approval decision can be made.'
        }
        
        recommendation = recommendation_map.get(decision, 'Manual review recommended.')
        story.append(Paragraph(recommendation, normal_style))
        
        # FOOTER
        story.append(Spacer(1, 0.3*cm))
        story.append(Paragraph("_" * 85, styles['Normal']))
        footer_text = (
            f"<b>Sentinela Fraud Detection System</b> | "
            f"Receipt: {result.get('file', 'N/A')} | "
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}"
        )
        story.append(Paragraph(footer_text, styles['Normal']))
        
        # Build PDF
        doc.build(story)
        buffer.seek(0)
        return buffer
        
    except Exception as e:
        st.error(f"❌ PDF generation error: {e}")
        import traceback
        st.error(traceback.format_exc())
        return None

# ============================================================================
# MAIN APPLICATION
# ============================================================================

def main():
    st.title("🛡️ Sentinela")
    st.markdown('<div class="header-subtitle">Enterprise Receipt Fraud Detection & Verification Platform (Enhanced for AI-Generated Receipts)</div>', unsafe_allow_html=True)
    
    if not api_key:
        st.error("🔑 Please enter your Gemini API Key in the sidebar to begin")
        st.info("💡 **Getting Started:** Enter your API key to unlock advanced fraud detection capabilities")
        return

    if "sentinel" not in st.session_state:
        with st.spinner(f"🚀 Initializing Sentinela with {model_option} model..."):
            try:
                st.session_state.sentinel = load_system(api_key, model_option)
                st.success(f"✅ Sentinela Ready (Model: {model_option})")
                time.sleep(0.3)
            except Exception as e:
                st.error(f"❌ Initialization Error: {e}")
                return
    elif st.session_state.selected_model != model_option:
        with st.spinner(f"🔄 Switching to {model_option} model..."):
            try:
                st.session_state.sentinel = load_system(api_key, model_option)
                st.session_state.selected_model = model_option
                st.success(f"✅ Model switched to {model_option}")
                time.sleep(0.3)
            except Exception as e:
                st.error(f"❌ Model switch error: {e}")
                return

    sentinel = st.session_state.sentinel

    tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs([
        "📤 Receipt Verification",
        "📊 Dashboard",
        "🚨 Alerts & Reports",
        "📋 Audit Trail",
        "🎯 Vendor Intelligence",
        "📈 Advanced Analytics",
        "📄 Receipt Reports"
    ])

    # ========================================================================
    # TAB 1: RECEIPT VERIFICATION
    # ========================================================================
    with tab1:
        st.header("📤 Receipt Verification")
        st.markdown("Upload and analyze receipt images for fraud detection (supports real, synthetic, and AI-generated receipts)")
        
        col1, col2 = st.columns([3, 1])
        
        with col1:
            uploaded_files = st.file_uploader(
                "Select Receipt Images",
                type=["jpg", "jpeg", "png", "webp"],
                accept_multiple_files=True,
                help="Upload single or batch receipts (real or AI-generated)"
            )
        
        with col2:
            st.markdown("<br>", unsafe_allow_html=True)
            process_btn = st.button("🔍 Analyze", use_container_width=True, type="primary")

        if uploaded_files and process_btn:
            if not uploaded_files:
                st.error("❌ Please select at least one receipt image")
                return
                
            results = []
            progress_bar = st.progress(0)
            status_text = st.empty()
            
            for idx, file in enumerate(uploaded_files):
                status_text.text(f"Processing {idx + 1}/{len(uploaded_files)}: {file.name}")
                progress_bar.progress((idx + 1) / len(uploaded_files))
                
                temp_path = os.path.join(tempfile.gettempdir(), file.name)
                try:
                    with open(temp_path, "wb") as f:
                        f.write(file.getbuffer())

                    result = sentinel.process_receipt(temp_path)
                    results.append((result, file))
                except Exception as e:
                    st.error(f"❌ Error processing {file.name}: {str(e)}")
                    results.append(({"error": str(e), "file": file.name}, file))
                finally:
                    try:
                        os.remove(temp_path)
                    except:
                        pass

            progress_bar.empty()
            status_text.empty()

            st.session_state.processed_results = results
            st.success(f"✅ Processed {len(results)} receipt(s)! View details in 'Receipt Reports' tab")

            for result_idx, (result, file_obj) in enumerate(results):
                st.markdown("---")
                
                if "error" in result:
                    st.markdown(f'<div class="error-box">❌ ERROR - {result.get("error")}</div>', unsafe_allow_html=True)
                    continue
                
                decision = result.get("final_decision", "UNKNOWN")
                image_type = result.get("image_type", "unknown")
                
                badge = f'<span class="synthetic-badge">🤖 {image_type.upper()}</span>' if image_type == "synthetic" else ""
                
                if decision == "APPROVED":
                    st.markdown(f'<div class="decision-approved">✅ APPROVED - Receipt Verified{badge}</div>', unsafe_allow_html=True)
                elif decision == "REJECTED":
                    st.markdown(f'<div class="decision-rejected">❌ REJECTED - Fraudulent Activity Detected{badge}</div>', unsafe_allow_html=True)
                else:
                    st.markdown(f'<div class="decision-review">⚠️ REQUIRES REVIEW - Manual Verification Needed{badge}</div>', unsafe_allow_html=True)

                col_img, col_summary = st.columns([1, 1])

                with col_img:
                    if file_obj:
                        st.image(file_obj, caption="Receipt", use_container_width=True)

                with col_summary:
                    st.subheader("📊 Summary")
                    summary = result.get("summary", {})
                    
                    col_a, col_b = st.columns(2)
                    with col_a:
                        st.metric("Decision", decision)
                        st.metric("Time", f"{summary.get('processing_time', 0):.2f}s")
                    with col_b:
                        st.metric("Risk Score", f"{summary.get('final_fraud_probability', 0):.1%}")
                        extraction_conf = result.get('layers', {}).get('extraction', {}).get('confidence', 0)
                        st.metric("Confidence", f"{extraction_conf:.0%}")

                fig_gauge = create_risk_gauge(summary.get('final_fraud_probability', 0), f"gauge_{result_idx}")
                st.plotly_chart(fig_gauge, use_container_width=True, key=f"risk_gauge_{result_idx}")

                with st.expander("📄 Plain Language Analysis", expanded=True):
                    explanation = result.get("explanation", {})
                    is_synthetic = image_type == "synthetic"
                    plain_explanation = format_analysis_explanation(explanation, is_synthetic)
                    st.markdown(f'<div class="plain-text-explanation">{plain_explanation}</div>', unsafe_allow_html=True)

                with st.expander("🔬 Technical Details & Data Science Report", expanded=False):
                    analysis_tabs = st.tabs(["Forensics", "Extraction", "Compliance", "Anomalies", "ML Model"])
                    
                    with analysis_tabs[0]:
                        st.write("**Image Forensic Analysis - Error Level Analysis (ELA)**")
                        forensic = result.get("layers", {}).get("forensic", {})
                        if forensic:
                            st.write(f"**Authenticity Score:** {forensic.get('overall_score', 0):.1%} (Range: 0-100%)")
                            st.write(f"*Interpretation: Scores below 30% indicate authentic images, 30-60% suggest possible tampering, above 60% indicate high probability of manipulation*")
                            st.write("")
                            st.write(f"**Compression Artifact Detection:** {forensic.get('compression_artifacts', 0):.1%}")
                            st.write(f"**Blur Detection Score:** {forensic.get('blur_detection', 0):.1%}")
                            st.write(f"**Assessment Status:** {forensic.get('status', 'Unknown').title()}")
                            st.write(f"**Analysis Method:** {forensic.get('method', 'Unknown')}")
                        st.divider()
                        st.write("**Technical Explanation:** Error Level Analysis examines JPEG compression artifacts to detect if portions of an image have been recompressed at different quality levels, indicating editing.")
                    
                    with analysis_tabs[1]:
                        st.write("**Optical Character Recognition (OCR) & Data Extraction Results**")
                        extraction = result.get("layers", {}).get("extraction", {})
                        if extraction:
                            st.write(f"**Vendor Extracted:** {extraction.get('vendor', 'Unknown')}")
                            st.write(f"**Transaction Date:** {extraction.get('date', 'Unknown')}")
                            st.write(f"**Total Amount:** ₹{extraction.get('total', 0):,.2f}")
                            st.write(f"**Extraction Confidence:** {extraction.get('confidence', 0):.0%}")
                            st.write(f"*Confidence below 50% indicates potential OCR errors or unclear receipt text*")
                            st.write(f"**Line Items Identified:** {len(extraction.get('line_items', []))} items detected")
                            st.write("")
                            st.write("**Extracted Items:**")
                            for idx, item in enumerate(extraction.get('line_items', [])[:5], 1):
                                st.write(f"  {idx}. {item}")
                        st.divider()
                        st.write("**Technical Explanation:** The AI model analyzes the receipt image using optical character recognition to extract structured data including merchant name, date, amount, and individual line items.")
                    
                    with analysis_tabs[2]:
                        st.write("**Compliance & Regulatory Assessment**")
                        compliance = result.get("layers", {}).get("compliance", {})
                        if compliance:
                            st.write(f"**Compliance Status:** {compliance.get('status', 'Unknown')}")
                            st.write(f"**Risk Assessment Score:** {compliance.get('risk_score', 0):.1%}")
                            violations = compliance.get('violations', [])
                            if violations:
                                st.warning(f"**Violations Detected: {len(violations)} issue(s)**")
                                for idx, v in enumerate(violations, 1):
                                    st.write(f"  {idx}. {v}")
                            else:
                                st.success("**Compliance: PASSED** - No regulatory violations identified")
                        st.divider()
                        st.write("**Technical Explanation:** Compliance checks validate receipt data against regulatory standards, including presence of required merchant information, reasonable transaction amounts, and data integrity requirements.")
                    
                    with analysis_tabs[3]:
                        st.write("**Anomaly Detection - Statistical Pattern Analysis**")
                        anomalies = result.get("layers", {}).get("anomalies", [])
                        if anomalies:
                            st.write(f"**Total Anomalies Detected: {len(anomalies)}**")
                            st.write("")
                            for anom in anomalies:
                                severity = anom.get('severity', 'low').upper()
                                severity_color = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "⚪")
                                st.write(f"{severity_color} **[{severity}]** {anom.get('message')}")
                                st.write(f"  *Type: {anom.get('type', 'unknown')} | Confidence: {anom.get('confidence', 0):.0%}*")
                                st.write("")
                        else:
                            st.info("No statistical anomalies detected - transaction pattern appears normal")
                        st.divider()
                        st.write("**Technical Explanation:** Anomaly detection uses isolation forests and statistical analysis to identify unusual patterns including: abnormal transaction amounts, suspicious timing, round numbers, or vendor-specific deviations from historical norms.")
                    
                    with analysis_tabs[4]:
                        st.write("**Machine Learning Fraud Prediction Model - Ensemble Approach**")
                        prediction = result.get("model_prediction", {})
                        if prediction:
                            st.write(f"**Final Fraud Probability:** {prediction.get('fraud_probability', 0):.1%}")
                            st.write(f"*This represents the model's confidence that the receipt is fraudulent (0% = definitely legitimate, 100% = definitely fraudulent)*")
                            st.write("")
                            st.write("**Model Component Breakdown:**")
                            st.write(f"  • **Base Model Score:** {prediction.get('base_score', 0):.1%} (from core fraud indicators)")
                            st.write(f"  • **Vendor Risk Adjustment:** {prediction.get('vendor_adjustment', 0):.1%} (adjustment based on vendor history)")
                            st.write(f"  • **Image Type:** {'AI-Generated/Synthetic' if prediction.get('is_synthetic') else 'Genuine Photograph'}")
                            st.write("")
                            st.write(f"**Prediction Method:** {prediction.get('method', 'Unknown').upper()}")
                            st.write("")
                            st.write("**Score Interpretation:**")
                            st.write("  - **0-25%**: Low risk, likely legitimate")
                            st.write("  - **25-50%**: Moderate risk, warrants review")
                            st.write("  - **50-75%**: High risk, likely fraudulent")
                            st.write("  - **75-100%**: Critical risk, almost certainly fraudulent")
                        st.divider()
                        st.write("**Technical Explanation:** The ensemble model combines multiple fraud indicators using weighted contributions: image tampering evidence (15%), OCR confidence (12%), compliance violations (25%), and historical fraud patterns (48%). Vendor-specific risk profiles provide contextual adjustment to final probability.")

                col1, col2, col3 = st.columns(3)
                with col1:
                    st.download_button(
                        "📥 Download JSON",
                        json.dumps(result, indent=2, default=str),
                        file_name=f"receipt_{file_obj.name.split('.')[0]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                        mime="application/json",
                        key=f"json_download_{result_idx}"
                    )
                with col2:
                    if PDF_AVAILABLE:
                        pdf_buffer = generate_pdf_report(result, sentinel, "report.pdf")
                        if pdf_buffer:
                            st.download_button(
                                "📄 Download PDF Report",
                                pdf_buffer.getvalue(),
                                file_name=f"receipt_report_{file_obj.name.split('.')[0]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                                mime="application/pdf",
                                key=f"pdf_download_{result_idx}"
                            )
                with col3:
                    st.download_button(
                        "📋 Download Summary",
                        json.dumps(result.get("summary", {}), indent=2, default=str),
                        file_name=f"summary_{file_obj.name.split('.')[0]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                        mime="application/json",
                        key=f"summary_download_{result_idx}"
                    )

    # ========================================================================
    # TAB 2: DASHBOARD
    # ========================================================================
    with tab2:
        st.header("📊 Dashboard")
        st.markdown("System-wide fraud detection metrics and performance overview")
        
        stats = sentinel.get_dashboard_stats()
        
        if not stats or stats.get("total_processed", 0) == 0:
            st.info("📊 No data available yet. Process receipts to view dashboard.")
        else:
            col1, col2, col3, col4, col5 = st.columns(5)
            with col1:
                st.metric("📦 Total Processed", stats.get("total_processed", 0))
            with col2:
                st.metric("✅ Approved", stats.get("approved", 0))
            with col3:
                st.metric("❌ Rejected", stats.get("rejected", 0))
            with col4:
                st.metric("⚠️ Escalated", stats.get("escalated", 0))
            with col5:
                st.metric("📈 Approval Rate", f"{stats.get('approval_rate', 0):.1f}%")

            st.markdown("---")

            col1, col2 = st.columns(2)

            with col1:
                decisions = {
                    "Approved": stats.get("approved", 0),
                    "Rejected": stats.get("rejected", 0),
                    "Escalated": stats.get("escalated", 0)
                }
                
                fig = go.Figure(data=[go.Pie(
                    labels=list(decisions.keys()),
                    values=list(decisions.values()),
                    marker=dict(colors=["#66bb6a", "#ef5350", "#ffa726"]),
                    hole=0.4
                )])
                fig.update_layout(title="Decision Distribution", template="plotly_dark", height=350)
                st.plotly_chart(fig, use_container_width=True, key="pie_chart")

            with col2:
                metrics_data = {
                    'Metric': ['Avg Confidence', 'Avg Risk'],
                    'Value': [
                        stats.get("avg_confidence", 0) * 100,
                        stats.get("avg_risk_score", 0) * 100
                    ]
                }
                
                fig = go.Figure(data=[
                    go.Bar(
                        x=metrics_data['Metric'],
                        y=metrics_data['Value'],
                        marker=dict(color=['#00d4ff', '#ff7043']),
                        text=[f"{v:.1f}%" for v in metrics_data['Value']],
                        textposition='outside'
                    )
                ])
                fig.update_layout(title="Performance Metrics", template="plotly_dark", height=350, yaxis_title="Percentage (%)")
                st.plotly_chart(fig, use_container_width=True, key="bar_chart")

            st.markdown("---")
            time_data = sentinel.get_time_series_data(days=30)
            if time_data and len(time_data.get('date', [])) > 0:
                df_ts = pd.DataFrame(time_data)
                fig_ts = px.line(df_ts, x='date', y='count', color='decision',
                               title='Transaction Decision Trends (30 Days)',
                               labels={'count': 'Count', 'date': 'Date', 'decision': 'Decision'})
                fig_ts.update_layout(template="plotly_dark", hovermode='x unified', height=400)
                st.plotly_chart(fig_ts, use_container_width=True, key="time_series")

            st.markdown("---")
            st.subheader("🚨 Fraud Summary")
            fraud_report = sentinel.get_fraud_report()
            
            if fraud_report:
                col1, col2, col3, col4 = st.columns(4)
                with col1:
                    st.metric("Rejected", fraud_report.get("total_rejected", 0))
                with col2:
                    st.metric("Escalated", fraud_report.get("total_escalated", 0))
                with col3:
                    st.metric("Fraud Amount", f"₹{fraud_report.get('total_fraud_amount', 0):,.0f}")
                with col4:
                    st.metric("Rejection Rate", f"{fraud_report.get('rejection_rate', 0):.2f}%")

    # ========================================================================
    # TAB 3: ALERTS & REPORTS
    # ========================================================================
    with tab3:
        st.header("🚨 Alerts & Reports")
        
        col1, col2 = st.columns(2)
        with col1:
            st.subheader("📬 Active Alerts")
            alerts = sentinel.get_alerts()
            if alerts:
                for alert in alerts[:10]:
                    severity_icon = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(alert.get('severity', 'LOW').upper(), "⚪")
                    st.warning(f"{severity_icon} **{alert.get('alert_type')}** - {alert.get('message')}")
            else:
                st.info("✅ No active alerts")
        
        with col2:
            st.subheader("📊 Alert Statistics")
            if alerts:
                alert_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
                for alert in alerts:
                    severity = alert.get('severity', 'LOW').upper()
                    if severity in alert_counts:
                        alert_counts[severity] += 1
                
                col_a, col_b, col_c = st.columns(3)
                with col_a:
                    st.metric("🔴 High", alert_counts['HIGH'])
                with col_b:
                    st.metric("🟡 Medium", alert_counts['MEDIUM'])
                with col_c:
                    st.metric("🟢 Low", alert_counts['LOW'])
            else:
                st.info("No alerts to display")

    # ========================================================================
    # TAB 4: AUDIT TRAIL
    # ========================================================================
    with tab4:
        st.header("📋 Audit Trail")
        st.markdown("Complete transaction log with filtering and export capabilities")
        
        logs = sentinel.get_audit_logs()
        
        if logs.empty:
            st.info("📋 No audit logs available yet.")
        else:
            col1, col2, col3 = st.columns(3)
            
            with col1:
                vendors = ["All"] + sorted(logs["vendor"].unique().tolist())
                vendor_filter = st.selectbox("Vendor Filter", vendors, key="vendor_select")
            
            with col2:
                decisions = ["All"] + sorted(logs["decision"].unique().tolist())
                decision_filter = st.selectbox("Decision Filter", decisions, key="decision_select")
            
            with col3:
                days = st.selectbox("Time Period", [7, 30, 60, 90], index=1, key="days_select")

            filtered = sentinel.get_audit_logs(days=days)
            if vendor_filter != "All":
                filtered = filtered[filtered["vendor"] == vendor_filter]
            if decision_filter != "All":
                filtered = filtered[filtered["decision"] == decision_filter]

            st.markdown(f"**📊 Records Found:** {len(filtered)}")
            
            display_cols = [col for col in [
                "timestamp", "vendor", "total_amount", "decision",
                "risk_score", "confidence", "processing_time", "source_type"
            ] if col in filtered.columns]
            
            st.dataframe(
                filtered[display_cols].sort_values("timestamp", ascending=False),
                use_container_width=True,
                height=400
            )

            csv = filtered.to_csv(index=False)
            st.download_button(
                "📥 Export to CSV",
                csv,
                file_name=f"audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                key="csv_export_btn"
            )

    # ========================================================================
    # TAB 5: VENDOR INTELLIGENCE
    # ========================================================================
    with tab5:
        st.header("🎯 Vendor Intelligence")
        st.markdown("Vendor risk profiling and fraud rate analysis")
        
        profiles = sentinel.get_all_vendor_profiles(limit=50)
        
        if not profiles:
            st.info("📊 No vendor profiles available yet. Process receipts to build vendor intelligence.")
        else:
            st.markdown(f"**Total Vendors Tracked:** {len(profiles)}")
            
            risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for profile in profiles:
                risk_level = profile.get('risk_level', 'LOW')
                if risk_level in risk_counts:
                    risk_counts[risk_level] += 1
            
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("🔴 Critical", risk_counts['CRITICAL'])
            with col2:
                st.metric("🔴 High", risk_counts['HIGH'])
            with col3:
                st.metric("🟡 Medium", risk_counts['MEDIUM'])
            with col4:
                st.metric("🟢 Low", risk_counts['LOW'])

            st.markdown("---")

            st.subheader("Vendor Risk Profiles")
            for profile in profiles[:15]:
                risk_level = profile.get('risk_level', 'LOW')
                
                if risk_level == 'CRITICAL':
                    color_icon = "🔴"
                elif risk_level == 'HIGH':
                    color_icon = "🔴"
                elif risk_level == 'MEDIUM':
                    color_icon = "🟡"
                else:
                    color_icon = "🟢"
                
                with st.container():
                    col1, col2, col3, col4, col5 = st.columns(5)
                    
                    with col1:
                        st.markdown(f"**{profile.get('vendor_name', 'Unknown')}**")
                    with col2:
                        st.metric("Transactions", profile.get('total_transactions', 0))
                    with col3:
                        st.metric("Fraud Rate", f"{profile.get('fraud_rate', 0):.1f}%")
                    with col4:
                        st.metric("Avg Amount", f"₹{profile.get('avg_amount', 0):,.0f}")
                    with col5:
                        st.metric("Risk", f"{color_icon} {risk_level}")

            st.markdown("---")
            vendor_df = sentinel.get_vendor_comparison(limit=10)
            if not vendor_df.empty:
                fig_vendor = px.bar(vendor_df, x='vendor', y='count',
                                   color='rejected_count',
                                   title='Top Vendors by Transaction Volume',
                                   labels={'count': 'Transactions', 'vendor': 'Vendor'})
                fig_vendor.update_layout(template="plotly_dark", height=400)
                st.plotly_chart(fig_vendor, use_container_width=True, key="vendor_chart")

    # ========================================================================
    # TAB 6: ADVANCED ANALYTICS
    # ========================================================================
    with tab6:
        st.header("📈 Advanced Analytics")
        st.markdown("In-depth transaction analysis and trend visualization")
        
        col1, col2 = st.columns(2)
        
        with col1:
            analysis_days = st.selectbox("Time Period Analysis", [7, 30, 60, 90], index=1, key="analytics_period")
        
        with col2:
            st.markdown("")

        st.subheader("📅 Daily Transaction Summary")
        daily_df = sentinel.get_daily_summary(days=analysis_days)
        
        if not daily_df.empty:
            fig = px.line(daily_df, x='date', y=['approved', 'rejected', 'escalated'],
                         title=f'Daily Decision Summary ({analysis_days} days)',
                         labels={'value': 'Count', 'date': 'Date'})
            fig.update_layout(template="plotly_dark", hovermode='x unified', height=400)
            st.plotly_chart(fig, use_container_width=True, key="daily_line_chart")
            
            fig_amount = px.area(daily_df, x='date', y='total_amount',
                               title=f'Daily Transaction Volume ({analysis_days} days)',
                               labels={'total_amount': 'Amount (₹)', 'date': 'Date'})
            fig_amount.update_layout(template="plotly_dark", height=350)
            st.plotly_chart(fig_amount, use_container_width=True, key="daily_area_chart")
        else:
            st.info("No data available for the selected period")

        st.markdown("---")

        st.subheader("📊 Risk Profile Heatmap")
        heatmap_data = sentinel.get_risk_heatmap_data(days=analysis_days)
        
        if heatmap_data:
            df_heatmap = pd.DataFrame(heatmap_data)
            if not df_heatmap.empty:
                pivot_df = df_heatmap.pivot_table(values='fraud_count', index='vendor', 
                                                 columns='amount_range', fill_value=0)
                
                fig_heatmap = px.imshow(pivot_df,
                                       labels=dict(x="Amount Range", y="Vendor", color="Fraud Cases"),
                                       title='Fraud Risk Heatmap: Vendor vs Amount Range',
                                       color_continuous_scale='RdYlGn_r')
                fig_heatmap.update_layout(template="plotly_dark", height=500)
                st.plotly_chart(fig_heatmap, use_container_width=True, key="heatmap_chart")
        else:
            st.info("No heatmap data available")

        st.markdown("---")

        st.subheader("⚡ System Performance Metrics")
        cache_stats = sentinel.get_cache_stats()
        
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Cache Hits", cache_stats.get('hits', 0))
        with col2:
            st.metric("Cache Misses", cache_stats.get('misses', 0))
        with col3:
            st.metric("Hit Rate", f"{cache_stats.get('hit_rate', 0):.1f}%")

    # ========================================================================
    # TAB 7: RECEIPT REPORTS
    # ========================================================================
    with tab7:
        st.header("📄 Receipt Reports")
        st.markdown("Comprehensive analysis and decision reports for processed receipts")
        
        if "processed_results" not in st.session_state or not st.session_state.processed_results:
            st.info("💡 Process receipts in the 'Receipt Verification' tab to view detailed reports here.")
        else:
            results = st.session_state.processed_results
            st.markdown(f"**Total Processed:** {len(results)} receipt(s)")
            
            if len(results) > 0:
                report_tabs = st.tabs([f"Receipt {i+1}" for i in range(len(results))])
                
                for tab_idx, (result, file_obj) in enumerate(results):
                    with report_tabs[tab_idx]:
                        if "error" in result:
                            st.markdown(f'<div class="error-box">❌ ERROR - {result.get("error")}</div>', unsafe_allow_html=True)
                            continue
                        
                        decision = result.get("final_decision", "UNKNOWN")
                        image_type = result.get("image_type", "unknown")
                        summary = result.get("summary", {})
                        
                        badge = f'<span class="synthetic-badge">🤖 {image_type.upper()}</span>' if image_type == "synthetic" else ""
                        
                        if decision == "APPROVED":
                            st.markdown(f'<div class="decision-approved">✅ APPROVED - Receipt Verified{badge}</div>', unsafe_allow_html=True)
                        elif decision == "REJECTED":
                            st.markdown(f'<div class="decision-rejected">❌ REJECTED - Fraudulent Activity Detected{badge}</div>', unsafe_allow_html=True)
                        else:
                            st.markdown(f'<div class="decision-review">⚠️ REQUIRES REVIEW - Manual Verification Needed{badge}</div>', unsafe_allow_html=True)
                        
                        col_img, col_report = st.columns([1, 2])
                        
                        with col_img:
                            if file_obj:
                                st.image(file_obj, caption="Receipt Image", use_container_width=True)
                        
                        with col_report:
                            st.subheader("📋 Decision Summary")
                            
                            st.markdown("**Key Metrics**")
                            metrics_col1, metrics_col2 = st.columns(2)
                            with metrics_col1:
                                st.markdown(f'<div class="metric-card"><b>Final Decision:</b> {decision}</div>', unsafe_allow_html=True)
                                st.markdown(f'<div class="metric-card"><b>Fraud Risk Score:</b> {summary.get("final_fraud_probability", 0):.1%}</div>', unsafe_allow_html=True)
                            with metrics_col2:
                                st.markdown(f'<div class="metric-card"><b>Processing Time:</b> {summary.get("processing_time", 0):.2f}s</div>', unsafe_allow_html=True)
                                extraction_conf = result.get("layers", {}).get("extraction", {}).get("confidence", 0)
                                st.markdown(f'<div class="metric-card"><b>Extraction Confidence:</b> {extraction_conf:.0%}</div>', unsafe_allow_html=True)
                            
                            st.markdown("**Receipt Details**")
                            extraction = result.get("layers", {}).get("extraction", {})
                            detail_col1, detail_col2 = st.columns(2)
                            with detail_col1:
                                st.markdown(f'<div class="metric-card"><b>Vendor:</b> {extraction.get("vendor", "N/A")}</div>', unsafe_allow_html=True)
                                st.markdown(f'<div class="metric-card"><b>Date:</b> {extraction.get("date", "N/A")}</div>', unsafe_allow_html=True)
                            with detail_col2:
                                st.markdown(f'<div class="metric-card"><b>Amount:</b> ₹{extraction.get("total", 0):.2f}</div>', unsafe_allow_html=True)
                                st.markdown(f'<div class="metric-card"><b>Image Type:</b> {image_type.upper()}</div>', unsafe_allow_html=True)
                        
                        st.markdown("---")
                        st.markdown("**📄 Plain Language Analysis**")
                        
                        explanation = result.get("explanation", {})
                        is_synthetic = image_type == "synthetic"
                        plain_explanation = format_analysis_explanation(explanation, is_synthetic)
                        st.markdown(f'<div class="plain-text-explanation">{plain_explanation}</div>', unsafe_allow_html=True)
                        
                        st.markdown("---")
                        st.markdown("**🚨 Risk Assessment**")
                        
                        forensic = result.get("layers", {}).get("forensic", {})
                        compliance = result.get("layers", {}).get("compliance", {})
                        anomalies = result.get("layers", {}).get("anomalies", [])
                        vendor_profile = result.get("layers", {}).get("vendor_profile", {})
                        dedup = result.get("layers", {}).get("deduplication", {})
                        
                        risk_factor_col1, risk_factor_col2 = st.columns(2)
                        
                        with risk_factor_col1:
                            st.markdown("**Detected Issues:**")
                            
                            if forensic.get("overall_score", 0) > 0.3:
                                st.markdown(f'<div class="risk-factor-high">⚠️ Image Authenticity Concern: {forensic.get("overall_score", 0):.1%} probability of tampering</div>', unsafe_allow_html=True)
                            
                            extraction_conf = result.get("layers", {}).get("extraction", {}).get("confidence", 0)
                            if extraction_conf < 0.5:
                                st.markdown(f'<div class="risk-factor-high">⚠️ Low Extraction Clarity: System could only clearly read {extraction_conf:.0%} of the receipt</div>', unsafe_allow_html=True)
                            
                            if dedup.get("is_duplicate", False):
                                st.markdown(f'<div class="risk-factor-high">⚠️ Duplicate Submission: This receipt has been submitted {dedup.get("resubmission_count", 1)} times before</div>', unsafe_allow_html=True)
                            
                            for anomaly in anomalies[:3]:
                                severity = anomaly.get("severity", "low")
                                if severity == "high":
                                    st.markdown(f'<div class="risk-factor-high">🔴 {anomaly.get("message")}</div>', unsafe_allow_html=True)
                                elif severity == "medium":
                                    st.markdown(f'<div class="risk-factor-medium">🟡 {anomaly.get("message")}</div>', unsafe_allow_html=True)
                                else:
                                    st.markdown(f'<div class="risk-factor-low">🟢 {anomaly.get("message")}</div>', unsafe_allow_html=True)
                            
                            if vendor_profile and vendor_profile.get('risk_level') in ['HIGH', 'CRITICAL']:
                                st.markdown(f'<div class="risk-factor-high">⚠️ Vendor Risk Alert: {vendor_profile.get("risk_level")} risk level ({vendor_profile.get("fraud_rate", 0):.1f}% of this vendor\'s receipts are fraudulent)</div>', unsafe_allow_html=True)
                        
                        with risk_factor_col2:
                            st.markdown("**Reason for Decision:**")
                            
                            explanation = result.get("explanation", {})
                            if explanation:
                                st.info(explanation.get('risk_summary', 'Analysis complete'))
                                
                                if explanation.get('top_factors'):
                                    st.markdown("**Top Contributing Factors:**")
                                    for factor in explanation.get('top_factors', []):
                                        st.markdown(f"• {factor[0]}: {factor[1]*100:.0f}% of the risk decision")
                            
                            st.markdown("**Compliance Status:**")
                            violations = compliance.get('violations', [])
                            if violations:
                                st.warning(f"⚠️ {len(violations)} compliance issue(s):")
                                for v in violations:
                                    st.markdown(f"  • {v}")
                            else:
                                st.success("✅ All compliance checks passed")
                        
                        st.markdown("---")
                        fig_gauge = create_risk_gauge(summary.get('final_fraud_probability', 0), f"report_gauge_{tab_idx}")
                        st.plotly_chart(fig_gauge, use_container_width=True, key=f"report_risk_gauge_{tab_idx}")
                        
                        with st.expander("🔬 Detailed Technical Analysis", expanded=False):
                            detail_tabs = st.tabs(["Forensics", "Extraction", "Compliance", "Anomalies", "ML Prediction"])
                            
                            with detail_tabs[0]:
                                st.write("**Forensic Image Analysis Report**")
                                st.json(forensic)
                            
                            with detail_tabs[1]:
                                st.write("**OCR & Data Extraction Results**")
                                st.json(result.get("layers", {}).get("extraction", {}))
                            
                            with detail_tabs[2]:
                                st.write("**Compliance & Regulatory Analysis**")
                                st.json(compliance)
                            
                            with detail_tabs[3]:
                                st.write("**Detected Anomalies & Unusual Patterns**")
                                st.json(anomalies)
                            
                            with detail_tabs[4]:
                                st.write("**Machine Learning Fraud Prediction**")
                                st.json(result.get("model_prediction", {}))
                        
                        st.markdown("---")
                        st.markdown("**📥 Export Report**")
                        col_download1, col_download2, col_download3 = st.columns(3)
                        
                        with col_download1:
                            st.download_button(
                                "📊 Download as JSON",
                                json.dumps(result, indent=2, default=str),
                                file_name=f"receipt_analysis_{file_obj.name.split('.')[0]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                                mime="application/json",
                                key=f"json_download_report_{tab_idx}"
                            )
                        
                        with col_download2:
                            if PDF_AVAILABLE:
                                pdf_buffer = generate_pdf_report(result, sentinel, "report.pdf")
                                if pdf_buffer:
                                    st.download_button(
                                        "📄 Download PDF Report",
                                        pdf_buffer.getvalue(),
                                        file_name=f"receipt_analysis_{file_obj.name.split('.')[0]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                                        mime="application/pdf",
                                        key=f"pdf_download_report_{tab_idx}"
                                    )
                        
                        with col_download3:
                            st.download_button(
                                "📋 Download Summary",
                                json.dumps({
                                    "decision": decision,
                                    "risk_score": summary.get("final_fraud_probability", 0),
                                    "vendor": summary.get("vendor", "Unknown"),
                                    "amount": summary.get("total_amount", 0),
                                    "processing_time": summary.get("processing_time", 0),
                                    "confidence": extraction_conf,
                                    "image_type": image_type,
                                    "timestamp": result.get("timestamp", ""),
                                    "vendor_risk_level": summary.get("vendor_risk_level", "UNKNOWN")
                                }, indent=2, default=str),
                                file_name=f"summary_{file_obj.name.split('.')[0]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                                mime="application/json",
                                key=f"summary_download_report_{tab_idx}"
                            )


if __name__ == "__main__":
    main()