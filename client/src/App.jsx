import './App.css'
import FormControl from '@mui/material/FormControl';
import InputLabel from '@mui/material/InputLabel';
import Input from '@mui/material/Input';
import FormHelperText from '@mui/material/FormHelperText';
function App() {

  const handleSub = () => {
    alert("clicked")
    console.log("hey hey");

  }
  return (
    <>

      <div className="p-6">
        <FormControl>
       <div>
         {/* First input */}
  <InputLabel htmlFor="email-input">Email address</InputLabel>
  <Input id="email-input" aria-describedby="email-helper" />

       </div>

       <div>
        

  {/* Second input */}
  <InputLabel htmlFor="name-input">Enter your name</InputLabel>
  <Input id="name-input" aria-describedby="name-helper" />
       </div>
 


        </FormControl>
      </div>
    </>
  )
}

export default App
