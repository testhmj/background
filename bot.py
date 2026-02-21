from telegram import Update
from telegram.ext import ApplicationBuilder, CommandHandler, ContextTypes
import httpx
import re
import dns.resolver

TOKEN = "8075284361:AAFMwun8CJ0GPsAnPVpoow8JiHJ29lVplns"
API_URL = "https://security-headers-api.onrender.com/check"



# -------- Command: /start --------
async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "👋 Welcome!\n\n"
        "Available Commands:\n"
        "/respheader example.com - Scan security headers\n"
        "/spf example.com - Check SPF record"
    )


# -------- Command: /respheader --------
async def respheader(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("❗ Usage: /respheader example.com")
        return

    domain = context.args[0]

    await update.message.reply_text(f"🔍 Scanning {domain}...")

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            response = await client.get(API_URL, params={"url": domain})

        if response.status_code != 200:
            await update.message.reply_text(f"❌ API Error: {response.text}")
            return

        data = response.json()

        score = data.get("score_out_of_100", "N/A")
        final_url = data.get("url_final", "N/A")
        headers = data.get("headers", {})

        msg = f"🌐 URL: {final_url}\n"
        msg += f"📊 Score: {score}/100\n\n"
        msg += "🛡 Security Headers:\n"

        for h, v in headers.items():
            status = "✅" if v.get("present") else "❌"
            verdict = v.get("verdict", "")
            msg += f"{status} {h}: {verdict}\n"

        await update.message.reply_text(msg)

    except Exception as e:
        await update.message.reply_text(f"❌ Error: {str(e)}")


# -------- Command: /spf --------
async def spf(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("❗ Usage: /spf example.com")
        return

    domain = context.args[0]

    await update.message.reply_text(f"📧 Checking SPF for {domain}...")

    try:
        answers = dns.resolver.resolve(domain, "TXT")

        spf_records = []

        for rdata in answers:
            # ✅ FIX: properly decode bytes
            txt = "".join([part.decode("utf-8") for part in rdata.strings])

            if txt.lower().startswith("v=spf1"):
                spf_records.append(txt)

        if not spf_records:
            await update.message.reply_text(f"❌ No SPF record found for {domain}")
            return

        msg = f"📧 SPF Record for {domain}:\n\n"
        for record in spf_records:
            msg += f"✅ {record}\n\n"

        await update.message.reply_text(msg)

    except dns.resolver.NoAnswer:
        await update.message.reply_text(f"❌ No TXT records found for {domain}")

    except dns.resolver.NXDOMAIN:
        await update.message.reply_text(f"❌ Domain does not exist")

    except Exception as e:
        await update.message.reply_text(f"❌ Error: {str(e)}")


# -------- Main --------
app = ApplicationBuilder().token(TOKEN).build()

app.add_handler(CommandHandler("start", start))
app.add_handler(CommandHandler("respheader", respheader))
app.add_handler(CommandHandler("spf", spf))

print("🤖 Bot running...")
app.run_polling()
