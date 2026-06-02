var express = require('express')
var helmet = require('helmet')
var validator = require('validator')
var bcrypt = require('bcrypt')
var jwt = require('jsonwebtoken')
var winston = require('winston')
const rateLimit = require('express-rate-limit')
const cors = require('cors')
const cookieParser = require('cookie-parser')
const csrf = require('csurf')

var app = express()

// Helmet with CSP
app.use(
    helmet({
        contentSecurityPolicy: {
            directives: {
                defaultSrc: ["'self'"]
            }
        }
    })
)

// CORS
app.use(cors({
    origin: 'http://localhost:5000'
}))

// Cookie Parser
app.use(cookieParser())

// Rate Limiting
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    message: "Too many requests. Please try again later."
})

app.use(limiter)

// Winston Logger
const logger = winston.createLogger({
    level: 'info',
    format: winston.format.json(),
    transports: [
        new winston.transports.Console(),
        new winston.transports.File({
            filename: 'security.log'
        })
    ]
})

// API Key Authentication
function verifyApiKey(req, res, next) {

    const apiKey = req.headers['x-api-key']

    if (apiKey !== 'my-secret-api-key') {

        logger.warn("Unauthorized API access attempt")

        return res.status(403).send('Access Denied')
    }

    next()
}

// Home Page
app.get('/', function (request, response) {

    logger.info("Home page accessed")

    response.send('Hello World!')
})

// Input Validation
app.get('/validate', function (request, response) {

    let email = "test@gmail.com"

    logger.info("Email validation route accessed")

    if (!validator.isEmail(email)) {

        logger.warn("Invalid email")

        return response.status(400).send("Invalid Email")
    }

    response.send("Valid Email")
})

// Password Hashing
app.get('/hash', async function (request, response) {

    let password = "mypassword123"

    logger.info("Password hashing route accessed")

    try {

        const hashedPassword = await bcrypt.hash(password, 10)

        logger.info("Password hashed successfully")

        response.send("Hashed Password: " + hashedPassword)

    } catch (err) {

        logger.error("Hashing error")

        response.status(500).send("Error hashing password")
    }
})

// JWT Generation
app.get('/token', function (request, response) {

    logger.info("Token generation route accessed")

    const user = {
        id: 1,
        name: "testuser"
    }

    const token = jwt.sign(
        user,
        "secretkey",
        { expiresIn: "1h" }
    )

    logger.info("JWT token generated")

    response.send(token)
})

// JWT Verification
app.get('/verify', function (request, response) {

    const token = request.query.token

    logger.info("Token verification route accessed")

    if (!token) {

        logger.warn("No token supplied")

        return response.status(400).send("Token is required")
    }

    try {

        const decoded = jwt.verify(token, "secretkey")

        logger.info("Token verified successfully")

        response.send({
            message: "Token is valid",
            data: decoded
        })

    } catch (err) {

        logger.error("Invalid token attempt")

        response.status(401).send("Invalid Token")
    }
})

// Protected API Route
app.get('/secure-data', verifyApiKey, (req, res) => {

    logger.info("Protected data accessed")

    res.send("Protected Data")
})

// SQL Injection Prevention Demo
app.get('/search', (req, res) => {

    const input = req.query.user

    logger.info("Search route accessed")

    if (!validator.isAlphanumeric(input || '')) {

        logger.warn("Invalid search input")

        return res.status(400).send("Invalid Input")
    }

    res.send("Search Successful")
})

// CSRF Protection
const csrfProtection = csrf({ cookie: true })

app.get('/form', csrfProtection, (req, res) => {

    logger.info("CSRF token generated")

    res.send(req.csrfToken())
})

// Start Server
app.listen(5000, function () {

    logger.info("Server started on localhost:5000")

    console.log("Node app is running at localhost:5000")
})