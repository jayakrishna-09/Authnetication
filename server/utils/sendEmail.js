const nodemailer = require('nodemailer');

/**
 * Nodemailer Transporter (Generic SMTP)
 * Works with Gmail, Outlook, CPanel SMTP, SendGrid SMTP, etc.
 *
 * Required ENV:
 * EMAIL_HOST
 * EMAIL_PORT
 * EMAIL_USER
 * EMAIL_PASS
 * EMAIL_FROM
 */

let transporter;

// Create transporter only once
function createTransporter() {
  if (!transporter) {
    transporter = nodemailer.createTransport({
      host: process.env.EMAIL_HOST,
      port: Number(process.env.EMAIL_PORT) || 587,
      secure: Number(process.env.EMAIL_PORT) === 465, // 465 = SSL, 587 = TLS
      auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS,
      },
      tls: {
        rejectUnauthorized: false, // prevents issues with self-signed certs
      },
    });
  }
  return transporter;
}

/**
 * Send Email Helper
 */
async function sendEmail({ to, subject, text, html, attachments }) {
  if (!to || !subject) {
    throw new Error("sendEmail requires 'to' and 'subject'");
  }

  const mailer = createTransporter();

  const mailOptions = {
    from: process.env.EMAIL_FROM || "Auth App <no-reply@localhost>",
    to,
    subject,
    text,
    html,
    attachments,
  };

  try {
    const info = await mailer.sendMail(mailOptions);
    console.log(" Email sent:", info.messageId);
    return info;
  } catch (error) {
    console.error(" Email sending failed:", error);
    throw new Error("Email sending failed");
  }
}

module.exports = sendEmail;
