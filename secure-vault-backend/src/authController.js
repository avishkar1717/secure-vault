// 1. Add this at the top of authController.js
const { sendEmail } = require('../services/emailService');

// 2. Add this inside your register function (usually after the user is saved)
try {
    // ... your code that saves the user to Supabase ...

    // ADD THIS PART:
    await sendEmail(
        req.body.email, 
        'Welcome to Secure Vault!', 
        'Hello! Your account has been created successfully. Welcome to your new Secure Vault!'
    );

    res.status(201).json({ message: 'User registered and welcome email sent!' });
} catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Registration failed.' });
}