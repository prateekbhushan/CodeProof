C_PATCH_GRAMMAR = r"""
    start: statement+
    
    ?statement: declaration
              | assignment
              | if_statement
              | function_call
              | return_statement
              
    declaration: type " " name ";" 
               | type " " name " = " expression ";"
               
    assignment: name " = " expression ";"
    
    if_statement: "if (" condition ") {" statement+ "}"
                | "if (" condition ") " statement
                
    function_call: name "(" arg_list? ");"
    
    return_statement: "return " expression ";"
                    | "return;"
                    
    condition: expression comparison expression
             | expression
             
    comparison: " < " | " <= " | " > " | " >= " | " == " | " != "
    
    ?expression: term
               | term " + " term
               | term " - " term
               
    ?term: name
         | number
         | string
         
    arg_list: expression (", " expression)*
    
    type: "int" | "char" | "void" | "float" | "double" | "char*" | "size_t"
    name: /[a-zA-Z_][a-zA-Z0-9_]*/
    number: /[0-9]+/
    string: /"[^"]*"/
    
    %import common.WS
    %ignore WS
"""
