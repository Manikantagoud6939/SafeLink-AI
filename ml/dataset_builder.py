"""Curated multi-channel dataset generator with strictly separated train and test splits."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from config import settings

# Strictly separate curated training examples (Email, SMS, URL - Phishing & Legitimate)
TRAIN_SAMPLES: list[tuple[str, int, str]] = [
    # --- EMAIL PHISHING (1) ---
    ("email", 1, "Subject: URGENT Microsoft 365 Password Expiry. Your account will be suspended within 2 hours unless you verify your password at http://micros0ft-login-verify.xyz/signin"),
    ("email", 1, "Dear User, unusual sign-in detected on your Outlook mailbox. Confirm your credentials and MFA code immediately to avoid suspension: http://outlook-auth-check.top/login"),
    ("email", 1, "From: IT Helpdesk <support@rnicrosoft-desk.xyz> Subject: Action Required. Click here to re-authenticate your Office 365 account before deactivation today."),
    ("email", 1, "Final Warning: Your corporate mailbox quota is full. Verify account password now at https://mail-quota-unlock.click/webmail"),
    ("email", 1, "Hi, I am in a board meeting and cannot take calls. Please process an urgent wire transfer of $18,500 to our updated bank account today. Keep this confidential."),
    ("email", 1, "Urgent Invoice Overdue: Kindly click the link below to confirm payment and avoid late penalty http://vendor-billing-portal.icu/pay"),
    ("email", 1, "Your PayPal account has been limited due to suspicious login activity. Update your billing card and password within 24 hours: http://paypa1-resolution.xyz/verify"),
    ("email", 1, "Security Notice: Unauthorized access from Russia detected on your Microsoft Entra account. Reset your password here http://entra-id-reset.support/auth"),
    ("email", 1, "Dear Valued Customer, your Amazon Prime billing failed. Confirm credit card details immediately or your account will be closed http://amazon-billing-check.top/update"),
    ("email", 1, "Please purchase 6 Apple gift cards urgently for a client surprise and email the scratch codes back to me right away."),
    ("email", 1, "Microsoft Account Team: Verify your identity immediately. Failure to comply will lock OneDrive access http://onedrive-share-verify.gq/login"),
    ("email", 1, "Apple ID Locked! We noticed an unrecognized sign-in. Unlock your account at http://appleid-security-alert.cf/verify"),
    ("email", 1, "HR Payroll Update: Re-enter your employee login and bank routing details to receive this month's salary http://hr-payroll-portal.work/login"),
    ("email", 1, "Your Google Workspace admin requires immediate verification. Enter your password and 2FA code at http://gsuite-verify-now.xyz/auth"),
    ("email", 1, "Netflix Billing Alert: Your membership is suspended. Click here to update payment method http://netflix-renew-billing.buzz/card"),
    ("email", 1, "From: Bank Security <alerts@gmail.com> Subject: Bank Verification Required. Your checking account is blocked, verify PIN and password immediately."),
    ("email", 1, "SharePoint Document Shared With You: Confidential Bonus Sheet. Sign in with Office365 credentials at http://sharepoint-doc-auth.top/view"),
    ("email", 1, "Docusign Alert: You have an urgent wire contract waiting. Login with your Microsoft email password http://docusign-viewer-auth.xyz/sign"),
    ("email", 1, "Account Suspended Notice: Confirm your social security number and banking login to restore access immediately."),
    ("email", 1, "Tax Refund Notification: You are eligible for a $940 IRS refund. Claim now by entering your bank details at http://irs-refund-claim.click/form"),
    ("email", 1, "Important: Your corporate VPN certificate expired today. Download update from http://198.51.100.77/vpn-update.exe"),
    ("email", 1, "From: CEO <exec.director@yahoo.com> Subject: Urgent Task. Are you at your desk? I need an immediate confidential favor involving gift cards."),
    ("email", 1, "Microsoft Teams Voicemail: You missed 2 encrypted audio messages. Listen by verifying your password at http://teams-voice-msg.xyz/play"),
    ("email", 1, "Bank Alert: Your online banking access is locked. Complete KYC update immediately via http://secure-kyc-portal.top/verify"),
    ("email", 1, "Action Required: Confirm your email password before 5 PM today or all incoming emails will bounce http://webmail-confirm-now.ml/login"),
    ("email", 1, "From: PayPal Support <service@paypal-verify-case.xyz> Your account requires urgent identity verification and card confirmation."),
    ("email", 1, "LinkedIn Security: Unusual login detected. Click here to confirm password http://linkedin-account-check.icu/signin"),
    ("email", 1, "Adobe Cloud Notice: Your shared PDF invoice requires Microsoft login verification at http://adobe-pdf-unlock.xyz/auth"),
    ("email", 1, "Congratulations! You won a corporate loyalty cash reward. Claim prize today by submitting banking info http://reward-claim-center.top"),
    ("email", 1, "Dropbox File Transfer: Urgent wire remittance advice. Authenticate with your work email password at http://dropbox-auth-viewer.click"),

    # --- EMAIL LEGITIMATE (0) ---
    ("email", 0, "Subject: Weekly Engineering Sync Notes. Hi team, thanks for joining today's sprint review. Check the updated docs at https://learn.microsoft.com/en-us/azure/ before Friday."),
    ("email", 0, "Hello everyone, please find attached the Q3 project roadmap agenda. Let me know if you need to reschedule Thursday's call."),
    ("email", 0, "From: GitHub <notifications@github.com> [SafeLink-AI] Pull request #42 merged into main by alex-dev. View changes on https://github.com/"),
    ("email", 0, "Hi Priya, could you review section 3 of the architecture specification when you have time this afternoon? Thanks, Rahul."),
    ("email", 0, "Subject: Monthly Cloud Newsletter. Read about new Azure security best practices and Defender updates at https://azure.microsoft.com/en-us/blog/"),
    ("email", 0, "Reminder: Your dental appointment at City Health Clinic is confirmed for Friday at 2:30 PM. Call our reception desk to reschedule."),
    ("email", 0, "Order Confirmation #88412: Thank you for your purchase of Python Programming Handbook. Track shipping anytime in your official account."),
    ("email", 0, "From: HR Team <hr@contoso.com> Friendly reminder to submit your annual leave preferences by next Wednesday via the internal portal."),
    ("email", 0, "Hey Alex, I renewed my Microsoft 365 family subscription yesterday. Are you free for coffee tomorrow morning?"),
    ("email", 0, "Subject: Security Awareness Training. Please complete Module 2 on the official learning portal before the end of the quarter."),
    ("email", 0, "Hi team, our database maintenance window is scheduled for Sunday 02:00-04:00 UTC. No action is required from developers."),
    ("email", 0, "Thank you for attending the Hackathon Kickoff! Slides and starter documentation are published on https://learn.microsoft.com/"),
    ("email", 0, "Subject: Receipt from CloudHost. Invoice #2026-109 for $19.00 has been paid automatically. Download your PDF receipt from your billing dashboard."),
    ("email", 0, "Hi Sarah, here is the meeting link for tomorrow's design review. Looking forward to walking through the dashboard mockups."),
    ("email", 0, "Welcome to Python Weekly Issue 610! Explore tutorials on FastAPI, scikit-learn pipelines, and testing best practices."),
    ("email", 0, "Subject: Library Book Due Reminder. Two borrowed books are due next Tuesday. Renew online through the university library website."),
    ("email", 0, "Hi John, please share your feedback on the draft slide deck by Monday noon so we can finalize speaker notes."),
    ("email", 0, "From: Travel Desk <travel@contoso.com> Your flight itinerary for next week's conference has been booked. Boarding passes open 24 hours prior."),
    ("email", 0, "Reminder: Please keep your password safe and enable Microsoft Authenticator number matching in your profile settings when convenient."),
    ("email", 0, "Hi team, urgent reminder to submit timesheets before Friday 6 PM for payroll processing. Have a great weekend!"),
    ("email", 0, "Subject: Conference Ticket Confirmed. Present this QR ticket or confirmation ID at Registration Desk A when you arrive."),
    ("email", 0, "Hello, we updated our privacy policy to improve transparency. No action is needed on your part to continue using the service."),
    ("email", 0, "Hi Mom, I reached Hyderabad safely and settled into the hostel. Will call you tonight after dinner."),
    ("email", 0, "Subject: Sprint Retrospective Notes. Great collaboration this week! Let's focus on improving unit test coverage next sprint."),
    ("email", 0, "From: Faculty Advisor <advisor@university.edu> Office hours this Wednesday are moved from 3 PM to 4 PM in Room 204."),
    ("email", 0, "Your monthly electricity bill statement is available in the official utility app. Autopay is scheduled for the 18th."),
    ("email", 0, "Subject: Code Review Feedback. Left two minor suggestions on the validation helper; tests look clean overall."),
    ("email", 0, "Hi, can we verify the conference room projector works before tomorrow's 10 AM hackathon demo?"),
    ("email", 0, "Thanks for registering for the developer webinar. We will send the official calendar invite shortly."),
    ("email", 0, "Hello team, please update your local Python dependencies before pulling the latest analytics branch."),

    # --- SMS PHISHING / SMISHING (1) ---
    ("sms", 1, "ALERT: Your bank account is temporarily locked. Reply with your 6-digit OTP verification code immediately at http://bit.ly/3xVerifyBank"),
    ("sms", 1, "USPS Parcel Notice: Delivery failed due to unpaid $2.99 customs fee. Update payment within 12 hours at http://parcel-fee-update.click/pay"),
    ("sms", 1, "URGENT KYC UPDATE: Your SBI bank account will be blocked today. Click http://sbi-kyc-update.xyz/login and enter OTP to reactivate."),
    ("sms", 1, "Congratulations! You won a $1,000 cash prize in our lucky draw. Claim now at http://win-prize-claim.top/bonus"),
    ("sms", 1, "HDFC Bank Alert: PAN KYC pending! Account blocked in 2 hours. Complete bank verification at http://hdfc-pan-kyc.icu/verify"),
    ("sms", 1, "FedEx Delivery Alert: Address incomplete. Confirm shipping address and pay $1.50 redelivery fee at http://fedex-redeliver.xyz/pay"),
    ("sms", 1, "Paytm KYC Expired: Update your Aadhaar and share OTP on http://paytm-kyc-help.tk/auth to avoid wallet freeze."),
    ("sms", 1, "Unpaid Highway Toll Notice: Pay $4.20 overdue balance today at http://ezpass-toll-pay.top/bill to prevent license suspension."),
    ("sms", 1, "Security Warning: Unusual login on your account. Send us the 6-digit OTP you just received to cancel this transaction."),
    ("sms", 1, "FREE iPhone 16 Pro Winner! You have been selected. Click here to claim your reward http://tinyurl.com/claim-free-phone"),
    ("sms", 1, "Electricity disconnection tonight at 9:30 PM! Call fake helpline or update bill immediately at http://power-bill-pay.click/now"),
    ("sms", 1, "Your debit card is suspended. Confirm PIN and card expiry at http://card-unlock-alert.xyz/verify"),
    ("sms", 1, "IRS Tax Refund Pending: Unclaimed $850 refund expires today. Enter bank details at http://tax-rebate-claim.buzz/start"),
    ("sms", 1, "DHL Customs Hold: Pay $3.45 clearance fee immediately at http://dhl-customs-fee.sbs/pay or parcel returns to sender."),
    ("sms", 1, "Microsoft Account Alert: Password compromised. Reply with your verification code or click http://ms-unlock-now.top/reset"),
    ("sms", 1, "ICICI Bank: Your account blocked due to missing KYC update. Verify account now http://icici-kyc-portal.cfd/update"),
    ("sms", 1, "You won Rs.50,000 cashback reward! Claim now by entering UPI PIN at http://upi-cashback-win.xyz/claim"),
    ("sms", 1, "Netflix Payment Failed: Update your credit card within 6 hours at http://netflix-sms-pay.work/billing"),
    ("sms", 1, "Job Offer Scam: Earn $500 daily liking videos! Message WhatsApp agent and pay registration fee at http://easy-task-earn.top"),
    ("sms", 1, "URGENT: Your SIM card will deactivate in 24h. Share your OTP now with customer support to keep number active."),
    ("sms", 1, "Bank Verification Required: Click http://rb.gy/bankkyc1 to enter ATM PIN and avoid permanent account block."),
    ("sms", 1, "Postal Service: Warehouse cannot deliver package. Confirm street address and card fee http://post-track-fee.cam/ship"),
    ("sms", 1, "కేవైసీ అప్‌డేట్ అత్యవసరం: మీ బ్యాంక్ ఖాతా బ్లాక్ కాకుండా ఉండటానికి వెంటనే OTP షేర్ చేయండి http://kyc-alert-te.xyz"),
    ("sms", 1, "तत्काल केवाईसी अपडेट: आपका बैंक खाता आज बंद हो जाएगा, अभी लिंक पर क्लिक करें और ओटीपी दर्ज करें http://bank-kyc-hi.top"),

    # --- SMS LEGITIMATE (0) ---
    ("sms", 0, "Your one-time verification code is 482910 for sign-in. Do NOT share this OTP with anyone, including bank staff."),
    ("sms", 0, "Reminder: Your dental checkup at City Health Clinic is tomorrow at 10:30 AM. Reply STOP to opt out."),
    ("sms", 0, "Hi! Your library book 'Clean Architecture' is ready for pickup at Desk 2 until Friday 5 PM."),
    ("sms", 0, "INR 1,250.00 debited from A/C XX4910 at Metro Supermarket. If not done by you, call our official helpline on the back of your card."),
    ("sms", 0, "Your Amazon order #402-99182 has been delivered to your front reception. Have a great day!"),
    ("sms", 0, "Flight AI-504 is on time and departs from Gate 14 at 6:45 PM. Please arrive 90 minutes before departure."),
    ("sms", 0, "OTP is 771204 for your login request. Never share this code over phone or message. Valid for 5 minutes."),
    ("sms", 0, "Hey, I'm running 10 minutes late because of traffic. Let's meet near the main canteen."),
    ("sms", 0, "Thank you for visiting Apollo Pharmacy. Your digital receipt ID is AP-99321."),
    ("sms", 0, "College Notice: Tomorrow's 9 AM Data Structures lab has been shifted to Lab 3."),
    ("sms", 0, "Your monthly broadband bill of Rs.799 was paid successfully. Thank you for using FiberNet."),
    ("sms", 0, "Cab arriving in 4 minutes: White Swift Dzire, Driver Ramesh. Share PIN 4129 only with the driver upon boarding."),
    ("sms", 0, "Happy Birthday! Wishing you a wonderful year ahead. Let's catch up this weekend."),
    ("sms", 0, "Train 12728 Godavari Express is scheduled to arrive on Platform 3 at 06:15 AM."),
    ("sms", 0, "Your doctor appointment is confirmed for Monday at 4:00 PM. Carry previous lab reports if available."),
    ("sms", 0, "Do not share your bank OTP 619044 with anyone. Use it only if you initiated the card payment of Rs.450."),
    ("sms", 0, "Hi team, lunch order has arrived at the office pantry. Please grab your box."),
    ("sms", 0, "Weather Advisory: Heavy rain expected in Hyderabad this evening; plan commute accordingly."),
    ("sms", 0, "Subscription confirmation: Your annual cloud storage plan renewed successfully. Manage preferences in the app."),
    ("sms", 0, "Mom: Please pick up milk and bread on your way home tonight."),
    ("sms", 0, "Reminder: Hackathon team check-in starts at 10:00 AM in Auditorium Hall B."),
    ("sms", 0, "Your parcel was handed over to security guard at Gate 1 at 3:12 PM."),
    ("sms", 0, "Bank Alert: Salary credit of INR 45,000 received in account XX8821. Balance info available in official mobile banking."),
    ("sms", 0, "Hi, can you send me the notes from today's cybersecurity lecture when you reach home?"),

    # --- URL PHISHING / MALICIOUS (1) ---
    ("url", 1, "http://micros0ft-login-verify.xyz/oauth2/signin?session=8921"),
    ("url", 1, "http://login.microsoftonline.com.verify-account-auth.xyz/common/oauth2/login"),
    ("url", 1, "http://198.51.100.42/login/verify/account"),
    ("url", 1, "https://microsoft.com@evil-phish-portal.top/signin"),
    ("url", 1, "https://xn--microsft-b4a.com/login/auth"),
    ("url", 1, "http://paypa1-account-suspended.click/confirm-billing"),
    ("url", 1, "http://bit.ly/3xVerifyBankNow"),
    ("url", 1, "https://tinyurl.com/update-kyc-reward"),
    ("url", 1, "http://secure-sbi-kyc-update.top/pan/otp"),
    ("url", 1, "http://parcel-redelivery-fee.click/pay/card"),
    ("url", 1, "https://apple-id-unlock-support.icu/verify/password"),
    ("url", 1, "http://office365-mfa-reset-portal.work/login"),
    ("url", 1, "http://203.0.113.19:8080/webmail/auth.html"),
    ("url", 1, "https://amazon-order-refund-claim.buzz/billing/update"),
    ("url", 1, "http://download-invoice-secure.xyz/payment.exe"),
    ("url", 1, "https://account-blocked-verify-now.ml/bank/login"),
    ("url", 1, "http://outlook-webmail-session-expired.gq/signin"),
    ("url", 1, "https://drive.google.com.evil-auth-check.top/login"),
    ("url", 1, "http://cutt.ly/claim-free-gift-card"),
    ("url", 1, "https://netflix-billing-suspended-update.support/card"),
    ("url", 1, "http://rnicrosoft-support-helpdesk.xyz/reset-password"),
    ("url", 1, "https://chase-bank-security-verify.cfd/auth/otp"),
    ("url", 1, "http://usps-package-customs-fee.sbs/pay"),
    ("url", 1, "https://login-microsoft-365-check.monster/oauth2"),

    # --- URL LEGITIMATE (0) ---
    ("url", 0, "https://learn.microsoft.com/en-us/entra/identity/"),
    ("url", 0, "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"),
    ("url", 0, "https://azure.microsoft.com/en-us/products/ai-foundry/"),
    ("url", 0, "https://github.com/Manikantagoud6939/SafeLink-AI"),
    ("url", 0, "https://www.wikipedia.org/wiki/Phishing"),
    ("url", 0, "https://docs.python.org/3/library/urllib.parse.html"),
    ("url", 0, "https://fastapi.tiangolo.com/tutorial/"),
    ("url", 0, "https://scikit-learn.org/stable/modules/linear_model.html"),
    ("url", 0, "https://support.microsoft.com/en-us/account-billing"),
    ("url", 0, "https://outlook.live.com/mail/0/"),
    ("url", 0, "https://portal.azure.com/"),
    ("url", 0, "https://www.google.com/search?q=cybersecurity+best+practices"),
    ("url", 0, "https://www.apple.com/privacy/"),
    ("url", 0, "https://www.amazon.com/gp/help/customer/display.html"),
    ("url", 0, "https://www.linkedin.com/learning/"),
    ("url", 0, "https://www.paypal.com/us/security"),
    ("url", 0, "https://aka.ms/entra-docs"),
    ("url", 0, "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"),
    ("url", 0, "https://owasp.org/www-project-top-ten/"),
    ("url", 0, "https://nvd.nist.gov/"),
    ("url", 0, "https://security.microsoft.com/"),
    ("url", 0, "https://www.github.com/features/security"),
    ("url", 0, "https://www.microsoft.com/en-us/security/business/siem-and-xdr/microsoft-defender"),
    ("url", 0, "https://pypi.org/project/scikit-learn/"),
]

# Strictly held-out, disjoint test dataset (unseen phrasing & edge cases)
TEST_SAMPLES: list[tuple[str, int, str]] = [
    # --- EMAIL PHISHING (1) ---
    ("email", 1, "Subject: Mailbox Deactivation Scheduled Today. Re-authenticate your Office365 password within 3 hours at http://o365-reauth-help.xyz/login"),
    ("email", 1, "From: Microsoft Billing <billing@microsft-invoice-pay.top> Your subscription renewal failed; update credit card immediately to prevent suspension."),
    ("email", 1, "Confidential Executive Request: Please wire $9,200 to our new vendor bank account right now while I am traveling and cannot answer calls."),
    ("email", 1, "Dear Customer, unauthorized activity was spotted on your banking profile. Verify account and ATM PIN at http://bank-alert-verify.click/auth"),
    ("email", 1, "SharePoint Alert: Annual Salary Adjustment shared with you. Confirm work credentials here http://sharepoint-viewer-login.icu/signin"),
    ("email", 1, "Final Notice: Claim your unclaimed employee tax rebate before midnight by entering SSN and routing number http://rebate-portal-claim.work"),
    ("email", 1, "From: IT Security <security@gmail.com> Mandatory MFA reset required! Enter your current password and 6-digit verification code immediately."),
    ("email", 1, "Your cloud mailbox is blocked from receiving messages. Click here to unlock your inbox http://webmail-unlock-access.buzz/auth"),
    ("email", 1, "Apple Support Warning: iCloud locked due to suspicious sign-in. Confirm Apple ID password at http://icloud-unlock-help.gq/login"),
    ("email", 1, "PayPal Security Center: Confirm your bank verification and card code within 12 hours or funds will be frozen http://pp-verify-case.sbs"),

    # --- EMAIL LEGITIMATE (0) ---
    ("email", 0, "Hi Dev Team, please check the updated API schema documentation on https://fastapi.tiangolo.com/ before tomorrow's integration sync."),
    ("email", 0, "Subject: Quarterly Town Hall Invitation. Join us in Auditorium A or via Microsoft Teams on Thursday at 3:00 PM."),
    ("email", 0, "Hello Ananya, your reimbursement claim #412 has been approved and will be credited in the next payroll cycle."),
    ("email", 0, "Reminder from IT: Official password policy updates are posted only on https://support.microsoft.com/en-us/security — never share codes over email."),
    ("email", 0, "Hi, thanks for sending the hackathon slides! I reviewed the architecture diagram and added one comment on slide 6."),
    ("email", 0, "Order Shipped: Your book 'Designing Secure Systems' is on the way. Track delivery inside your verified account page."),
    ("email", 0, "Subject: Internship Interview Confirmation. Your technical panel interview is scheduled for Monday at 11:00 AM IST."),
    ("email", 0, "Hey, I noticed an urgent typo in the README header—mind fixing that line before our Friday release?"),
    ("email", 0, "From: University Library <library@university.edu> Thank you for returning your books on time. Zero fines due."),
    ("email", 0, "Welcome to GitHub Copilot tips! Learn keyboard shortcuts and code review workflows at https://github.com/features"),

    # --- SMS PHISHING / SMISHING (1) ---
    ("sms", 1, "KYC Warning: Your bank account is blocked today. Update PAN details and verify OTP immediately at http://kyc-bank-help.xyz/form"),
    ("sms", 1, "Post Office Alert: Incomplete address stopped your parcel. Pay $2.10 redelivery fee at http://post-parcel-fee.top/pay"),
    ("sms", 1, "WINNER! You won a Rs.25,000 shopping voucher. Claim now by confirming debit card PIN at http://voucher-win-claim.click"),
    ("sms", 1, "Bank Fraud Dept: Reply with your 6-digit OTP right now to stop an unauthorized transfer of $1,500."),
    ("sms", 1, "Toll Notice: Your vehicle has an unpaid toll balance. Settle within 24 hours at http://toll-pay-portal.icu/bill"),
    ("sms", 1, "Account Suspended: Unusual sign-in on your wallet. Click http://tinyurl.com/wallet-kyc-fix and enter passcode."),
    ("sms", 1, "URGENT: Your mobile banking is deactivated. Complete bank verification immediately at http://mbanking-verify.sbs/login"),
    ("sms", 1, "Congratulations! Free reward points expiring tonight. Claim cash prize at http://bit.ly/claim-reward-99"),

    # --- SMS LEGITIMATE (0) ---
    ("sms", 0, "Your verification OTP is 390142 for online shopping checkout. Do NOT share this OTP with anyone."),
    ("sms", 0, "Reminder: Car service appointment confirmed for Saturday at 9:30 AM at Green Motors."),
    ("sms", 0, "INR 620.00 spent on Debit Card XX1120 at FreshMart. Call official toll-free customer care if unrecognized."),
    ("sms", 0, "Hi, I reached the train station. Wait near Platform 1 entrance."),
    ("sms", 0, "Your electricity payment of Rs.1,420 has been processed. Receipt #EL-7821 is saved in your app."),
    ("sms", 0, "Never share your PIN or OTP 882104 with callers. Use this code only on your active banking screen."),
    ("sms", 0, "University Exam Cell: Hall tickets for Semester 6 are available on the official student portal."),
    ("sms", 0, "Delivery Update: Your grocery order will arrive between 6 PM and 7 PM today."),

    # --- URL PHISHING / MALICIOUS (1) ---
    ("url", 1, "http://office365-secure-login-verify.xyz/auth/signin"),
    ("url", 1, "https://support.microsoft.com.account-check-portal.top/login"),
    ("url", 1, "http://192.0.2.88/banking/kyc-update"),
    ("url", 1, "https://paypal.com@verify-billing-alert.click/signin"),
    ("url", 1, "https://xn--pypal-4ve.com/login"),
    ("url", 1, "http://bit.ly/urgent-kyc-otp-verify"),
    ("url", 1, "http://sbi-bank-kyc-expired.icu/otp"),
    ("url", 1, "http://parcel-customs-redelivery.work/payment.exe"),

    # --- URL LEGITIMATE (0) ---
    ("url", 0, "https://learn.microsoft.com/en-us/defender-office-365/"),
    ("url", 0, "https://accounts.google.com/ServiceLogin"),
    ("url", 0, "https://github.com/tiangolo/fastapi"),
    ("url", 0, "https://www.microsoft.com/en-us/microsoft-365"),
    ("url", 0, "https://stackoverflow.com/questions"),
    ("url", 0, "https://www.python.org/downloads/"),
    ("url", 0, "https://owasp.org/www-community/attacks/Phishing"),
    ("url", 0, "https://aka.ms/security"),
]


def write_dataset_csvs(data_dir: Path | None = None) -> tuple[Path, Path]:
    """Write strictly disjoint train_dataset.csv and test_dataset.csv files."""
    target_dir = data_dir or settings.DATA_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    train_texts = {t for _, _, t in TRAIN_SAMPLES}
    test_texts = {t for _, _, t in TEST_SAMPLES}
    overlap = train_texts & test_texts
    if overlap:
        raise ValueError(f"Train/test leakage detected for {len(overlap)} sample(s)!")

    train_path = target_dir / "train_dataset.csv"
    test_path = target_dir / "test_dataset.csv"

    for path, rows in ((train_path, TRAIN_SAMPLES), (test_path, TEST_SAMPLES)):
        with path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["id", "channel", "label", "text"])
            for idx, (channel, label, text) in enumerate(rows, start=1):
                writer.writerow([idx, channel, label, text])

    return train_path, test_path


def load_dataset_csv(path: Path) -> list[dict]:
    """Load labelled samples from CSV into list of dicts."""
    records: list[dict] = []
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            records.append(
                {
                    "id": int(row["id"]),
                    "channel": row["channel"].strip().lower(),
                    "label": int(row["label"]),
                    "text": row["text"],
                }
            )
    return records


if __name__ == "__main__":
    tr, te = write_dataset_csvs()
    print(f"Created train={tr} ({len(TRAIN_SAMPLES)} rows) and test={te} ({len(TEST_SAMPLES)} rows)")
