const express = require("express");
const dotenv = require("dotenv");
const cors = require("cors");
const connectDB = require("./config/db.js");
const authRoutes = require("./routes/authRoutes.js");
const passport = require("./config/passport"); 


dotenv.config();

connectDB();

const app = express()

app.use(cors());
app.use(express.json());

app.use(passport.initialize());
app.use("/api/auth", authRoutes);


const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Server started running on the port ${PORT}`);
});