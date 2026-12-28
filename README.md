# SELECTION ASTRA — Backend (Hindi Guide)

यह ZIP आपके मौजूदा `server.js` पर आधारित है। इसमें किताबों (Books) का कोई अलग मॉड्यूल नहीं जोड़ा गया है।

## 1. इस फोल्डर में क्या है?

- `server.js` — Express + MongoDB backend का मुख्य कोड।
- `.env.example` — जरूरी environment variables के नाम और उदाहरण।
- `README-HI.md` — setup और API modules की आसान जानकारी।

## 2. Android / Render पर उपयोग

1. ZIP extract करें।
2. अपने GitHub repository में मौजूदा `server.js` का backup रखें।
3. इस ZIP के `server.js` को repository के root में रखें।
4. `package.json` में नीचे दिए packages उपलब्ध होने चाहिए:
   `dotenv`, `express`, `mongoose`, `cors`, `helmet`, `express-rate-limit`, `bcryptjs`, `jsonwebtoken`
5. Render में Start Command `node server.js` रखें।
6. Render के Environment में `.env.example` के variables असली values के साथ भरें। Secret या password किसी के साथ साझा न करें।

## 3. Environment variables

`.env.example` में सिर्फ placeholder values हैं। उन्हें सीधे production में इस्तेमाल न करें।

- `MONGODB_URI` — MongoDB Atlas connection string
- `JWT_SECRET` — कम-से-कम 32 characters का random secret
- `ALLOWED_ORIGINS` — frontend का exact origin, जैसे `https://yourname.github.io`
- `NODE_ENV` — production deployment पर `production`
- `PORT` — Render आम तौर पर खुद देता है; local testing के लिए `3000`

## 4. Backend में मौजूद मुख्य हिस्से

- Account: email OTP, registration, login, profile और password change
- Courses: course list, course details, lessons और access checks
- Batches: batches, live classes और attendance
- Tests: test sessions, server-side submission, grading और leaderboard
- Purchase / Access: access requests और admin approval
- Study Material: study material listing और access endpoint
- Notifications: notifications और read status
- Student interaction: video comments, doubts और chat
- Admin: dashboard overview, students, CRUD management और reports

## 5. जरूरी सीमाएँ — deploy से पहले पढ़ें

1. **Email OTP अभी Demo Mode में है।** Send-OTP endpoint response में demo code लौटाता है; यह असली email delivery नहीं है। इसे production verification न मानें।
2. **Paid Study Material access अधूरा है।** मौजूदा access endpoint paid material के लिए `403` दे सकता है। Paid material बेचने से पहले इसे ठीक करना जरूरी है।
3. **पुराने test frontend की compatibility जाँचें।** पुराना `/api/attempts` endpoint `410` दे सकता है। नया test submission flow `/api/tests/:id/submit` session और answers मांगता है।
4. `Railway-test.html` का पुराना hardcoded question bank अपने-आप MongoDB में migrate नहीं होता।
5. Frontend की हर API call को इस backend के route और request format से मिलाकर test करें।

## 6. Syntax check

Node.js वाले environment में:

```bash
node --check server.js
```

यह सिर्फ JavaScript syntax जाँचता है। इससे MongoDB connection, login, OTP, payment/access या frontend compatibility की पुष्टि नहीं होती।

## 7. सुरक्षा

- `.env` या असली secrets GitHub पर upload न करें।
- `JWT_SECRET`, MongoDB URI, admin password और email API key किसी को न भेजें।
- पहले test/staging deployment पर routes जाँचें; फिर production users के लिए खोलें।
