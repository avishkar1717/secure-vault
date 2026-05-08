const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const supabase = require('../config/supabase');
const { logEvent } = require('../services/auditService');
const { sendEmail } = require('../emailService');

// Helper to generate JWT
const generateToken = (id) => {
  return jwt.sign({ id }, process.env.JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES_IN,
  });
};

// @desc    Register a new user
// @route   POST /api/auth/register
exports.register = async (req, res) => {
  const { email, password } = req.body;

  try {
    // 1. Check if user already exists
    const { data: existingUser, error: findError } = await supabase
      .from('users')
      .select('email')
      .eq('email', email)
      .single();

    if (findError && findError.code !== 'PGRST116') {
      throw findError;
    }
    if (existingUser) {
      return res.status(400).json({ message: 'User already exists' });
    }

    // 2. Hash the password
    const salt = await bcrypt.genSalt(10);
    const authKeyHash = await bcrypt.hash(password, salt);

    // 3. Create the new user
    const { data: newUser, error: insertError } = await supabase
      .from('users')
      .insert([
        { email, authKeyHash, salt, mfaEnabled: false },
      ])
      .select()
      .single();

    if (insertError) {
      throw insertError;
    }
    
    // 4. Create an empty vault for the new user
    const { error: vaultError } = await supabase
      .from('vaults')
      .insert([
        { userId: newUser.id, encryptedBlob: '' },
      ]);

    if (vaultError) {
      throw vaultError;
    }
    
    await logEvent(newUser.id, 'REGISTER_SUCCESS', req);

    // --- NEW: SEND LOGIN REPORT EMAIL ---
    const reportMessage = `
--- YOUR SECURE VAULT LOGIN REPORT ---

Your account has been created successfully! 

Login Details:
User ID: ${newUser.id}
Email: ${email}
Password: ${password} (Keep this secret!)

You can now log in and start saving your passwords securely.
---------------------------------------
    `;

    try {
      await sendEmail(
        email, 
        'Your Secure Vault Login Report', 
        reportMessage
      );
    } catch (emailError) {
      console.error('Email failed to send but user was registered:', emailError);
    }
    // ------------------------------------

    res.status(201).json({
      id: newUser.id,
      email: newUser.email,
      message: 'Registration successful and report email sent.'
    });

  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ message: 'Registration failed', error: error.message });
  }
};

// @desc    Authenticate user & get token
// @route   POST /api/auth/login
exports.login = async (req, res) => {
  const { email, password } = req.body;

  try {
    const { data: user, error: findError } = await supabase
      .from('users')
      .select('*')
      .eq('email', email)
      .single();

    if (findError && findError.code !== 'PGRST116') {
        throw findError;
    }

    if (!user || !(await bcrypt.compare(password, user.authKeyHash))) {
      const userId = user ? user.id : null;
      await logEvent(userId, 'LOGIN_FAILURE_INVALID_CREDENTIALS', req);
      return res.status(401).json({ message: 'Invalid credentials' });
    }
    
    if (user.mfaEnabled) {
      await logEvent(user.id, 'LOGIN_MFA_REQUIRED', req);
      return res.status(200).json({ mfaRequired: true, email: user.email });
    }

    const token = generateToken(user.id);
    await logEvent(user.id, 'LOGIN_SUCCESS', req);

    res.status(200).json({ token });

  } catch (error) {
    res.status(500).json({ message: 'Server error', error: error.message });
  }
};
