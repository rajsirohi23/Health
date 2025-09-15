const jwt = require('jsonwebtoken');
const db = require('../config/database');

// JWT token verification middleware
const authenticateToken = async (req, res, next) => {
    try {
        const authHeader = req.headers['authorization'];
        const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN
        
        if (!token) {
            return res.status(401).json({ 
                error: 'Access token required',
                code: 'TOKEN_REQUIRED'
            });
        }
        
        // Verify token
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        
        // Check if user still exists and is active
        const user = await db.findById('users', decoded.userId);
        if (!user || !user.is_active) {
            return res.status(403).json({ 
                error: 'Invalid or inactive user',
                code: 'USER_INVALID'
            });
        }
        
        // Check if account is locked
        if (user.locked_until && new Date(user.locked_until) > new Date()) {
            return res.status(423).json({ 
                error: 'Account temporarily locked',
                code: 'ACCOUNT_LOCKED',
                lockedUntil: user.locked_until
            });
        }
        
        // Add user info to request
        req.user = {
            id: user.id,
            email: user.email,
            userType: user.user_type,
            isActive: user.is_active,
            emailVerified: user.email_verified
        };
        
        // Update last activity
        await db.update('users', { last_login: new Date() }, { id: user.id });
        
        next();
    } catch (error) {
        if (error.name === 'TokenExpiredError') {
            return res.status(401).json({ 
                error: 'Token expired',
                code: 'TOKEN_EXPIRED'
            });
        }
        
        if (error.name === 'JsonWebTokenError') {
            return res.status(403).json({ 
                error: 'Invalid token',
                code: 'TOKEN_INVALID'
            });
        }
        
        console.error('Auth middleware error:', error);
        return res.status(500).json({ 
            error: 'Authentication failed',
            code: 'AUTH_ERROR'
        });
    }
};

// Middleware to check if user is a patient
const requirePatient = (req, res, next) => {
    if (req.user.userType !== 'patient') {
        return res.status(403).json({ 
            error: 'Patient access required',
            code: 'PATIENT_REQUIRED'
        });
    }
    next();
};

// Middleware to check if user is a doctor
const requireDoctor = (req, res, next) => {
    if (req.user.userType !== 'doctor') {
        return res.status(403).json({ 
            error: 'Doctor access required',
            code: 'DOCTOR_REQUIRED'
        });
    }
    next();
};

// Middleware to check if user is an admin
const requireAdmin = (req, res, next) => {
    if (req.user.userType !== 'admin') {
        return res.status(403).json({ 
            error: 'Admin access required',
            code: 'ADMIN_REQUIRED'
        });
    }
    next();
};

// Middleware to check if email is verified
const requireEmailVerified = (req, res, next) => {
    if (!req.user.emailVerified) {
        return res.status(403).json({ 
            error: 'Email verification required',
            code: 'EMAIL_NOT_VERIFIED'
        });
    }
    next();
};

// Middleware to check if user can access specific patient data
const requirePatientAccess = async (req, res, next) => {
    try {
        const patientId = req.params.patientId || req.body.patientId;
        
        if (req.user.userType === 'patient') {
            // Patients can only access their own data
            const patient = await db.findOne('patients', { user_id: req.user.id });
            if (!patient || patient.id !== patientId) {
                return res.status(403).json({ 
                    error: 'Access denied to patient data',
                    code: 'PATIENT_ACCESS_DENIED'
                });
            }
        } else if (req.user.userType === 'doctor') {
            // Doctors can access patient data if they have treated them
            const hasAccess = await db.query(
                `SELECT 1 FROM medical_records mr 
                 JOIN doctors d ON mr.doctor_id = d.id 
                 WHERE mr.patient_id = ? AND d.user_id = ? 
                 LIMIT 1`,
                [patientId, req.user.id]
            );
            
            if (hasAccess.length === 0) {
                return res.status(403).json({ 
                    error: 'Access denied to patient data',
                    code: 'DOCTOR_ACCESS_DENIED'
                });
            }
        } else if (req.user.userType !== 'admin') {
            return res.status(403).json({ 
                error: 'Access denied',
                code: 'ACCESS_DENIED'
            });
        }
        
        next();
    } catch (error) {
        console.error('Patient access check error:', error);
        return res.status(500).json({ 
            error: 'Access check failed',
            code: 'ACCESS_CHECK_ERROR'
        });
    }
};

// Generate JWT token
const generateToken = (userId, userType) => {
    return jwt.sign(
        { 
            userId, 
            userType,
            iat: Math.floor(Date.now() / 1000)
        },
        process.env.JWT_SECRET,
        { 
            expiresIn: process.env.JWT_EXPIRES_IN || '7d',
            issuer: 'sehat-setu'
        }
    );
};

// Generate refresh token
const generateRefreshToken = (userId) => {
    return jwt.sign(
        { userId, type: 'refresh' },
        process.env.JWT_REFRESH_SECRET || process.env.JWT_SECRET,
        { 
            expiresIn: '30d',
            issuer: 'sehat-setu'
        }
    );
};

// Verify refresh token
const verifyRefreshToken = (token) => {
    try {
        const decoded = jwt.verify(token, process.env.JWT_REFRESH_SECRET || process.env.JWT_SECRET);
        return decoded.type === 'refresh' ? decoded : null;
    } catch (error) {
        return null;
    }
};

// Optional authentication (for public endpoints that benefit from auth)
const optionalAuth = async (req, res, next) => {
    try {
        const authHeader = req.headers['authorization'];
        const token = authHeader && authHeader.split(' ')[1];
        
        if (token) {
            const decoded = jwt.verify(token, process.env.JWT_SECRET);
            const user = await db.findById('users', decoded.userId);
            
            if (user && user.is_active) {
                req.user = {
                    id: user.id,
                    email: user.email,
                    userType: user.user_type,
                    isActive: user.is_active,
                    emailVerified: user.email_verified
                };
            }
        }
    } catch (error) {
        // Ignore auth errors in optional auth
        console.log('Optional auth failed:', error.message);
    }
    
    next();
};

module.exports = {
    authenticateToken,
    requirePatient,
    requireDoctor,
    requireAdmin,
    requireEmailVerified,
    requirePatientAccess,
    generateToken,
    generateRefreshToken,
    verifyRefreshToken,
    optionalAuth
};