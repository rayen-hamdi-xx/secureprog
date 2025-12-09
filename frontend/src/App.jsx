
import { BrowserRouter, Routes, Route } from 'react-router-dom'
import HomePage from './home.jsx'
import ReviewPage from './review.jsx'


function App() {

  return (
  <div className='h-screen w-screen grid grid-rows-[auto_1fr] overflow-x-hidden'>
    <header className="border-b border-border h-fit bg-card">
      <div className="container mx-auto px-4 py-6">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold text-foreground">AI Security Review</h1>
            <p className="text-muted-foreground mt-1">Review and manage your AI security scans</p>
          </div>
        </div>
      </div>
    </header>
    <div className='bg-gray-50 h-full w-full px-8'>
    <BrowserRouter>
    

      {/* Route Definitions */}
      <Routes>
        <Route path="/" element={<HomePage />} />
        <Route path="/reviews/:scanId" element={<ReviewPage />} />
      </Routes>
    </BrowserRouter>
    </div>
  </div>
  );
}


export default App
