// Invented emails for trying the app. The look-alike domains are examples, not real senders.
export const SAMPLES = {
    phish: `From: "PayPal Support" <service@paypa1-resolution-center.com>
To: customer@example.org
Subject: Your account has been limited
Authentication-Results: mx.example.org; spf=softfail; dkim=fail; dmarc=fail
Content-Type: text/html

<p>Dear Customer,</p>
<p>We noticed unusual activity in your PayPal account. For your protection we have temporarily limited what you can do with the account until you confirm your identity.</p>
<p><a href="http://paypa1-resolution-center.com/signin?cmd=_login-run">https://www.paypal.com/signin</a></p>
<p>Please log in and enter your password to complete the verification. If we do not hear from you within 48 hours your account will be closed permanently.</p>
<p>Sincerely,<br>PayPal</p>`,
    payroll: `From: Dana Whitfield <dana.whitfield.office@gmail.com>
To: payroll@brightpath-logistics.com
Subject: Pay account

Hi Marcus,

I changed banks last week and need my salary sent to the new account before Friday's run. Can you update my direct deposit if I send you the details here?

I'm travelling and can't log in to the HR portal, so I'm only reachable by email. Please keep this between us until it's sorted.

Thanks,
Dana`,
    legit: `From: GitHub <noreply@github.com>
To: dev@example.org
Subject: [GitHub] Please reset your password
Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=github.com; dkim=pass header.d=github.com; dmarc=pass header.from=github.com

We heard that you lost your GitHub password. Sorry about that!

But don't worry! You can use the following link to reset your password:

https://github.com/password_reset/4f8a2c19d0e7b3

If you don't use this link within 3 hours, it will expire.

Thanks,
The GitHub Team`
};
